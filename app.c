#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <input/input.h>
#include <notification/notification_messages.h>
#include <nfc/nfc.h>
#include <nfc/nfc_device.h>
#include <nfc/nfc_listener.h>
#include <nfc/protocols/mf_classic/mf_classic.h>
#include <nfc/helpers/nfc_data_generator.h>
#include <flipper_format/flipper_format.h>
#include <storage/storage.h>
#include <lib/toolbox/stream/file_stream.h>
#include <stdint.h>

#define TAG "Unsaflok"
#define MF_CLASSIC_1K_SECTORS 16
#define BLOCKS_PER_SECTOR 4
#define TRAILER_OFFSET 3

typedef enum {
    StateIdle,
    StateDetecting,
    StateDeriving,
    StateEmulating,
} UnsaflokState;

typedef struct {
    FuriMutex* mutex;
    Nfc* nfc;
    NfcDevice* nfc_device;
    NfcListener* listener;
    NotificationApp* notifications;
    FuriString* status;
    uint8_t sector_keys[MF_CLASSIC_1K_SECTORS][6];
    uint32_t card_uid;
    bool running;
    UnsaflokState state;
    MfClassicData* card_data;
    NfcPoller* poller;
} UnsaflokContext;

static const uint8_t SAFOK_MASTER_KEY[6] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

/**
 * Derive Saflok sector keys from card UID.
 */
static void derive_saflok_keys(UnsaflokContext* ctx) {
    uint8_t uid_bytes[4];
    memcpy(uid_bytes, &ctx->card_uid, 4);
    
    for(int sector = 0; sector < MF_CLASSIC_1K_SECTORS; sector++) {
        // Simple XOR-based derivation
        ctx->sector_keys[sector][0] = uid_bytes[0] ^ SAFOK_MASTER_KEY[0] ^ (sector & 0xFF);
        ctx->sector_keys[sector][1] = uid_bytes[1] ^ SAFOK_MASTER_KEY[1] ^ ((sector >> 8) & 0xFF);
        ctx->sector_keys[sector][2] = uid_bytes[2] ^ SAFOK_MASTER_KEY[2];
        ctx->sector_keys[sector][3] = uid_bytes[3] ^ SAFOK_MASTER_KEY[3];
        ctx->sector_keys[sector][4] = uid_bytes[0] ^ SAFOK_MASTER_KEY[4];
        ctx->sector_keys[sector][5] = uid_bytes[1] ^ SAFOK_MASTER_KEY[5];
    }
}

/**
 * Create a Mifare Classic card with derived keys
 */
static void create_card_with_keys(UnsaflokContext* ctx) {
    if(ctx->card_data) {
        if(ctx->card_data->iso14443_3a_data) {
            iso14443_3a_free(ctx->card_data->iso14443_3a_data);
        }
        mf_classic_free(ctx->card_data);
    }
    
    ctx->card_data = mf_classic_alloc();
    
    // Initialize ISO14443-3A data
    Iso14443_3aData* iso_data = iso14443_3a_alloc();
    iso_data->uid_len = 4;
    memcpy(iso_data->uid, &ctx->card_uid, 4);
    iso_data->atqa[0] = 0x04;
    iso_data->atqa[1] = 0x00;
    iso_data->sak = 0x08;
    
    ctx->card_data->iso14443_3a_data = iso_data;
    ctx->card_data->type = MfClassicType1k;
    
    // Initialize all blocks to zero
    for(int i = 0; i < 64; i++) {
        memset(ctx->card_data->block[i].data, 0, 16);
    }
    
    // Set keys in trailer blocks
    for(int sector = 0; sector < MF_CLASSIC_1K_SECTORS; sector++) {
        uint8_t trailer_block = sector * BLOCKS_PER_SECTOR + TRAILER_OFFSET;
        
        // Set key A in trailer (first 6 bytes)
        memcpy(ctx->card_data->block[trailer_block].data, ctx->sector_keys[sector], 6);
        
        // Default access conditions (0xFF0780)
        ctx->card_data->block[trailer_block].data[6] = 0xFF;
        ctx->card_data->block[trailer_block].data[7] = 0x07;
        ctx->card_data->block[trailer_block].data[8] = 0x80;
        ctx->card_data->block[trailer_block].data[9] = 0x00;
        
        // Set key B same as key A (last 6 bytes)
        memcpy(ctx->card_data->block[trailer_block].data + 10, ctx->sector_keys[sector], 6);
    }
    
    FURI_LOG_I(TAG, "Card created with UID: %08lX", ctx->card_uid);
}

/**
 * Save card dump to /ext/nfc/ as a flipper format file.
 */
static void save_card_dump(UnsaflokContext* ctx) {
    if(!ctx->card_data) return;
    
    Storage* storage = furi_record_open(RECORD_STORAGE);
    FlipperFormat* ff = flipper_format_file_alloc(storage);
    FuriString* file_path = furi_string_alloc_printf("/ext/nfc/saflok_%08lX.nfc", ctx->card_uid);
    
    // Create directory if not exists
    storage_simply_mkdir(storage, "/ext/nfc");
    
    FURI_LOG_I(TAG, "Saving to %s", furi_string_get_cstr(file_path));
    
    // Open file and save
    if(flipper_format_file_open_always(ff, furi_string_get_cstr(file_path))) {
        // Write file header
        flipper_format_write_header_cstr(ff, "Flipper NFC device", 2);
        
        // Write device type
        flipper_format_write_string_cstr(ff, "Device type", "Mifare Classic");
        
        // Write UID
        flipper_format_write_hex(ff, "UID", (uint8_t*)&ctx->card_uid, 4);
        
        // Write ISO14443-3A data
        uint8_t atqa[2] = {0x04, 0x00};
        uint8_t sak = 0x08;
        flipper_format_write_hex(ff, "ATQA", atqa, 2);
        flipper_format_write_hex(ff, "SAK", &sak, 1);
        
        // Write Mifare Classic type
        flipper_format_write_string_cstr(ff, "Mifare Classic type", "1K");
        
        // Write blocks
        FuriString* block_str = furi_string_alloc();
        for(int i = 0; i < 64; i++) {
            furi_string_printf(block_str, "Block %d", i);
            flipper_format_write_hex(ff, furi_string_get_cstr(block_str), 
                                    ctx->card_data->block[i].data, 16);
        }
        furi_string_free(block_str);
        
        flipper_format_file_close(ff);
        FURI_LOG_I(TAG, "Save completed");
        notification_message(ctx->notifications, &sequence_success);
    } else {
        FURI_LOG_E(TAG, "Failed to open file for writing");
        notification_message(ctx->notifications, &sequence_error);
    }
    
    flipper_format_free(ff);
    furi_string_free(file_path);
    furi_record_close(RECORD_STORAGE);
}

/**
 * Start emulating the card using derived data.
 */
static void start_emulation(UnsaflokContext* ctx) {
    furi_assert(ctx);
    
    if(!ctx->card_data) {
        create_card_with_keys(ctx);
    }
    
    // Create listener for emulation
    ctx->listener = nfc_listener_alloc(ctx->nfc, NfcProtocolMfClassic, ctx->card_data);
    if(ctx->listener) {
        nfc_listener_start(ctx->listener, NULL, NULL);
        ctx->state = StateEmulating;
        notification_message(ctx->notifications, &sequence_success);
        FURI_LOG_I(TAG, "Emulation started for UID %08lX", ctx->card_uid);
        furi_string_printf(ctx->status, "Emulating: %08lX", ctx->card_uid);
    }
}

/**
 * Input callback for button presses.
 */
static void input_callback(InputEvent* input_event, void* ctx) {
    UnsaflokContext* unsaflok = ctx;
    
    if(input_event->type == InputTypeShort) {
        if(input_event->key == InputKeyOk) {
            if(unsaflok->state == StateIdle) {
                unsaflok->state = StateDetecting;
                furi_string_set(unsaflok->status, "Hold card to Flipper...");
                FURI_LOG_I(TAG, "Starting detection");
            } else if(unsaflok->state == StateEmulating) {
                // Stop emulation and return to idle
                if(unsaflok->listener) {
                    nfc_listener_stop(unsaflok->listener);
                    nfc_listener_free(unsaflok->listener);
                    unsaflok->listener = NULL;
                }
                unsaflok->state = StateIdle;
                furi_string_set(unsaflok->status, "");
                FURI_LOG_I(TAG, "Emulation stopped");
            }
        } else if(input_event->key == InputKeyBack) {
            unsaflok->running = false;
        }
    }
}

/**
 * Render the GUI.
 */
static void render_callback(Canvas* canvas, void* ctx) {
    UnsaflokContext* unsaflok = ctx;
    furi_check(furi_mutex_acquire(unsaflok->mutex, FuriWaitForever) == FuriStatusOk);
    
    canvas_clear(canvas);
    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str(canvas, 0, 12, "Unsaflok");
    
    canvas_set_font(canvas, FontSecondary);
    switch(unsaflok->state) {
        case StateIdle:
            canvas_draw_str(canvas, 0, 28, "Press OK to scan");
            canvas_draw_str(canvas, 0, 40, "Saflok keycard");
            break;
            
        case StateDetecting:
            canvas_draw_str(canvas, 0, 28, "Detecting card...");
            canvas_draw_str(canvas, 0, 40, furi_string_get_cstr(unsaflok->status));
            break;
            
        case StateDeriving:
            canvas_draw_str(canvas, 0, 28, "Deriving keys...");
            break;
            
        case StateEmulating: {
            canvas_draw_str(canvas, 0, 28, "Emulating card");
            canvas_draw_str(canvas, 0, 40, "Press OK to stop");
            char uid_str[32];
            snprintf(uid_str, sizeof(uid_str), "UID: %08lX", unsaflok->card_uid);
            canvas_draw_str(canvas, 0, 55, uid_str);
            break;
        }
    }
    
    furi_mutex_release(unsaflok->mutex);
}

/**
 * Poller callback for card detection.
 */
static NfcCommand poller_callback(NfcGenericEvent event, void* context) {
    UnsaflokContext* ctx = context;
    NfcCommand cmd = NfcCommandContinue;
    
    // Check if we have a valid ISO14443-3A event
    if(event.protocol == NfcProtocolIso14443_3a) {
        Iso14443_3aPoller* iso_poller = event.instance;
        const Iso14443_3aData* iso_data = iso14443_3a_poller_get_data(iso_poller);
        
        if(iso_data && iso_data->uid_len == 4) {
            memcpy(&ctx->card_uid, iso_data->uid, 4);
            FURI_LOG_I(TAG, "Card detected with UID: %08lX", ctx->card_uid);
            
            // Stop poller
            cmd = NfcCommandStop;
            
            // Move to next state
            furi_mutex_acquire(ctx->mutex, FuriWaitForever);
            ctx->state = StateDeriving;
            furi_mutex_release(ctx->mutex);
        }
    }
    
    return cmd;
}

/**
 * Application entry point.
 */
int32_t unsaflok_app(void* p) {
    UNUSED(p);
    UnsaflokContext* ctx = malloc(sizeof(UnsaflokContext));
    
    // Initialize context
    ctx->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    ctx->nfc = nfc_alloc();
    ctx->nfc_device = nfc_device_alloc();
    ctx->notifications = furi_record_open(RECORD_NOTIFICATION);
    ctx->status = furi_string_alloc();
    ctx->running = true;
    ctx->state = StateIdle;
    ctx->listener = NULL;
    ctx->poller = NULL;
    ctx->card_data = NULL;
    ctx->card_uid = 0;
    memset(ctx->sector_keys, 0, sizeof(ctx->sector_keys));
    
    // Setup GUI
    ViewPort* view_port = view_port_alloc();
    view_port_draw_callback_set(view_port, render_callback, ctx);
    view_port_input_callback_set(view_port, input_callback, ctx);
    
    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, view_port, GuiLayerFullscreen);
    
    FURI_LOG_I(TAG, "App started");
    
    // Main loop
    while(ctx->running) {
        furi_mutex_acquire(ctx->mutex, FuriWaitForever);
        
        // State machine
        switch(ctx->state) {
            case StateIdle:
                break;
                
            case StateDetecting:
                furi_mutex_release(ctx->mutex);
                
                if(!ctx->poller) {
                    ctx->poller = nfc_poller_alloc(ctx->nfc, NfcProtocolIso14443_3a);
                    nfc_poller_start(ctx->poller, poller_callback, ctx);
                }
                
                furi_delay_ms(100);
                furi_mutex_acquire(ctx->mutex, FuriWaitForever);
                break;
                
            case StateDeriving: {
                furi_mutex_release(ctx->mutex);
                
                // Stop poller
                if(ctx->poller) {
                    nfc_poller_stop(ctx->poller);
                    nfc_poller_free(ctx->poller);
                    ctx->poller = NULL;
                }
                
                // Derive keys
                derive_saflok_keys(ctx);
                
                // Create card and save dump
                create_card_with_keys(ctx);
                save_card_dump(ctx);
                
                furi_mutex_acquire(ctx->mutex, FuriWaitForever);
                ctx->state = StateEmulating;
                break;
            }
                
            case StateEmulating:
                if(!ctx->listener) {
                    furi_mutex_release(ctx->mutex);
                    start_emulation(ctx);
                    furi_mutex_acquire(ctx->mutex, FuriWaitForever);
                }
                break;
        }
        
        furi_mutex_release(ctx->mutex);
        view_port_update(view_port);
        furi_delay_ms(100);
    }
    
    FURI_LOG_I(TAG, "Cleaning up...");
    
    // Cleanup
    if(ctx->listener) {
        nfc_listener_stop(ctx->listener);
        nfc_listener_free(ctx->listener);
    }
    if(ctx->poller) {
        nfc_poller_stop(ctx->poller);
        nfc_poller_free(ctx->poller);
    }
    if(ctx->card_data) {
        if(ctx->card_data->iso14443_3a_data) {
            iso14443_3a_free(ctx->card_data->iso14443_3a_data);
        }
        mf_classic_free(ctx->card_data);
    }
    nfc_device_free(ctx->nfc_device);
    nfc_free(ctx->nfc);
    furi_string_free(ctx->status);
    
    if(ctx->mutex) {
        furi_mutex_free(ctx->mutex);
    }
    
    gui_remove_view_port(gui, view_port);
    view_port_free(view_port);
    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_NOTIFICATION);
    
    free(ctx);
    FURI_LOG_I(TAG, "App exited");
    
    return 0;
}
