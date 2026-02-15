import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import uart, text
from esphome.const import CONF_ID, CONF_NAME

DEPENDENCIES = ["uart"]
AUTO_LOAD = ["json"]

gree_bridge_ns = cg.esphome_ns.namespace("gree_bridge")
GreeBridge = gree_bridge_ns.class_("GreeBridge", cg.Component, uart.UARTDevice)

CONF_AES_KEY = "aes_key"
CONF_MODEL = "model"
CONF_MID = "mid"
CONF_MAC = "mac"

CONF_AES_KEY_TEXT = "aes_key_text"
CONF_NAME_TEXT = "name_text"
CONF_MODEL_TEXT = "model_text"
CONF_MID_TEXT = "mid_text"

CONF_XFAN = "xfan"
CONF_HEALTH = "health"
CONF_QUIET = "quiet"
CONF_TURBO = "turbo"
CONF_SWING_LR = "swing_lr"
CONF_SWING_UD = "swing_ud"

CONFIG_SCHEMA = cv.Schema({
    cv.GenerateID(): cv.declare_id(GreeBridge),
    cv.Required(CONF_AES_KEY): cv.string,
    cv.Optional(CONF_NAME, default="Gree AC"): cv.string,
    cv.Optional(CONF_MODEL, default="gree"): cv.string,
    cv.Optional(CONF_MID, default="10001"): cv.string,
    cv.Optional(CONF_MAC): cv.mac_address,
    cv.Optional(CONF_AES_KEY_TEXT): cv.use_id(text.Text),
    cv.Optional(CONF_NAME_TEXT): cv.use_id(text.Text),
    cv.Optional(CONF_MODEL_TEXT): cv.use_id(text.Text),
    cv.Optional(CONF_MID_TEXT): cv.use_id(text.Text),
    cv.Optional(CONF_XFAN, default=True): cv.boolean,
    cv.Optional(CONF_HEALTH, default=True): cv.boolean,
    cv.Optional(CONF_QUIET, default=True): cv.boolean,
    cv.Optional(CONF_TURBO, default=True): cv.boolean,
    cv.Optional(CONF_SWING_LR, default=True): cv.boolean,
    cv.Optional(CONF_SWING_UD, default=True): cv.boolean,
}).extend(cv.COMPONENT_SCHEMA).extend(uart.UART_DEVICE_SCHEMA)

def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    yield cg.register_component(var, config)
    yield uart.register_uart_device(var, config)

    cg.add(var.set_aes_key(config[CONF_AES_KEY]))
    cg.add(var.set_name(config[CONF_NAME]))
    cg.add(var.set_model(config[CONF_MODEL]))
    cg.add(var.set_mid(config[CONF_MID]))
    if CONF_MAC in config:
        cg.add(var.set_mac(config[CONF_MAC].as_hex()))

    if CONF_AES_KEY_TEXT in config:
        text_var = yield cg.get_variable(config[CONF_AES_KEY_TEXT])
        cg.add(var.set_aes_key_text(text_var))
    if CONF_NAME_TEXT in config:
        text_var = yield cg.get_variable(config[CONF_NAME_TEXT])
        cg.add(var.set_name_text(text_var))
    if CONF_MODEL_TEXT in config:
        text_var = yield cg.get_variable(config[CONF_MODEL_TEXT])
        cg.add(var.set_model_text(text_var))
    if CONF_MID_TEXT in config:
        text_var = yield cg.get_variable(config[CONF_MID_TEXT])
        cg.add(var.set_mid_text(text_var))

    cg.add(var.set_xfan_enabled(config[CONF_XFAN]))
    cg.add(var.set_health_enabled(config[CONF_HEALTH]))
    cg.add(var.set_quiet_enabled(config[CONF_QUIET]))
    cg.add(var.set_turbo_enabled(config[CONF_TURBO]))
    cg.add(var.set_swing_lr_enabled(config[CONF_SWING_LR]))
    cg.add(var.set_swing_ud_enabled(config[CONF_SWING_UD]))
