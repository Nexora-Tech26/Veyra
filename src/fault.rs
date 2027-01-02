//! AMD64 early fatal exceptions. No interrupt return or scheduler yet.
use crate::{log, serial, stop, Error, DISPLAY};
use core::{
    arch::{asm, global_asm},
    fmt,
    sync::atomic::{AtomicBool, Ordering},
};

static ACTIVE: AtomicBool = AtomicBool::new(false);
pub fn report(title: &str, reason: fmt::Arguments, location: fmt::Arguments) -> ! {
    unsafe { asm!("cli", options(nostack)) }
    if ACTIVE.swap(true, Ordering::Relaxed) {
        serial(b"VEYRA_NESTED_FAULT\r\n");
        stop()
    }
    log(
        Error,
        "fatal",
        format_args!("{} / {} / {}", title, reason, location),
    );
    if let Some(screen) = unsafe { DISPLAY } {
        screen.fatal(title, reason, location);
    }
    serial(if title == "KERNEL PANIC" {
        b"VEYRA_PANIC\r\n"
    } else {
        b"VEYRA_EXCEPTION\r\n"
    });
    stop()
}

global_asm!(
    r#"
.text
veyra_vector_0:
push 0
push 0
jmp veyra_common
veyra_vector_1:
push 0
push 1
jmp veyra_common
veyra_vector_2:
push 0
push 2
jmp veyra_common
veyra_vector_3:
push 0
push 3
jmp veyra_common
veyra_vector_4:
push 0
push 4
jmp veyra_common
veyra_vector_5:
push 0
push 5
jmp veyra_common
veyra_vector_6:
push 0
push 6
jmp veyra_common
veyra_vector_7:
push 0
push 7
jmp veyra_common
veyra_vector_8:
push 8
jmp veyra_common
veyra_vector_9:
push 0
push 9
jmp veyra_common
veyra_vector_10:
push 10
jmp veyra_common
veyra_vector_11:
push 11
jmp veyra_common
veyra_vector_12:
push 12
jmp veyra_common
veyra_vector_13:
push 13
jmp veyra_common
veyra_vector_14:
push 14
jmp veyra_common
veyra_vector_15:
push 0
push 15
jmp veyra_common
veyra_vector_16:
push 0
push 16
jmp veyra_common
veyra_vector_17:
push 17
jmp veyra_common
veyra_vector_18:
push 0
push 18
jmp veyra_common
veyra_vector_19:
push 0
push 19
jmp veyra_common
veyra_vector_20:
push 0
push 20
jmp veyra_common
veyra_vector_21:
push 21
jmp veyra_common
veyra_vector_22:
push 0
push 22
jmp veyra_common
veyra_vector_23:
push 0
push 23
jmp veyra_common
veyra_vector_24:
push 0
push 24
jmp veyra_common
veyra_vector_25:
push 0
push 25
jmp veyra_common
veyra_vector_26:
push 0
push 26
jmp veyra_common
veyra_vector_27:
push 0
push 27
jmp veyra_common
veyra_vector_28:
push 0
push 28
jmp veyra_common
veyra_vector_29:
push 29
jmp veyra_common
veyra_vector_30:
push 30
jmp veyra_common
veyra_vector_31:
push 0
push 31
jmp veyra_common
veyra_vector_32:
push 0
push 32
jmp veyra_common
veyra_vector_33:
push 0
push 33
jmp veyra_common
veyra_vector_34:
push 0
push 34
jmp veyra_common
veyra_vector_35:
push 0
push 35
jmp veyra_common
veyra_vector_36:
push 0
push 36
jmp veyra_common
veyra_vector_37:
push 0
push 37
jmp veyra_common
veyra_vector_38:
push 0
push 38
jmp veyra_common
veyra_vector_39:
push 0
push 39
jmp veyra_common
veyra_vector_40:
push 0
push 40
jmp veyra_common
veyra_vector_41:
push 0
push 41
jmp veyra_common
veyra_vector_42:
push 0
push 42
jmp veyra_common
veyra_vector_43:
push 0
push 43
jmp veyra_common
veyra_vector_44:
push 0
push 44
jmp veyra_common
veyra_vector_45:
push 0
push 45
jmp veyra_common
veyra_vector_46:
push 0
push 46
jmp veyra_common
veyra_vector_47:
push 0
push 47
jmp veyra_common
veyra_vector_48:
push 0
push 48
jmp veyra_common
veyra_vector_49:
push 0
push 49
jmp veyra_common
veyra_vector_50:
push 0
push 50
jmp veyra_common
veyra_vector_51:
push 0
push 51
jmp veyra_common
veyra_vector_52:
push 0
push 52
jmp veyra_common
veyra_vector_53:
push 0
push 53
jmp veyra_common
veyra_vector_54:
push 0
push 54
jmp veyra_common
veyra_vector_55:
push 0
push 55
jmp veyra_common
veyra_vector_56:
push 0
push 56
jmp veyra_common
veyra_vector_57:
push 0
push 57
jmp veyra_common
veyra_vector_58:
push 0
push 58
jmp veyra_common
veyra_vector_59:
push 0
push 59
jmp veyra_common
veyra_vector_60:
push 0
push 60
jmp veyra_common
veyra_vector_61:
push 0
push 61
jmp veyra_common
veyra_vector_62:
push 0
push 62
jmp veyra_common
veyra_vector_63:
push 0
push 63
jmp veyra_common
veyra_vector_64:
push 0
push 64
jmp veyra_common
veyra_vector_65:
push 0
push 65
jmp veyra_common
veyra_vector_66:
push 0
push 66
jmp veyra_common
veyra_vector_67:
push 0
push 67
jmp veyra_common
veyra_vector_68:
push 0
push 68
jmp veyra_common
veyra_vector_69:
push 0
push 69
jmp veyra_common
veyra_vector_70:
push 0
push 70
jmp veyra_common
veyra_vector_71:
push 0
push 71
jmp veyra_common
veyra_vector_72:
push 0
push 72
jmp veyra_common
veyra_vector_73:
push 0
push 73
jmp veyra_common
veyra_vector_74:
push 0
push 74
jmp veyra_common
veyra_vector_75:
push 0
push 75
jmp veyra_common
veyra_vector_76:
push 0
push 76
jmp veyra_common
veyra_vector_77:
push 0
push 77
jmp veyra_common
veyra_vector_78:
push 0
push 78
jmp veyra_common
veyra_vector_79:
push 0
push 79
jmp veyra_common
veyra_vector_80:
push 0
push 80
jmp veyra_common
veyra_vector_81:
push 0
push 81
jmp veyra_common
veyra_vector_82:
push 0
push 82
jmp veyra_common
veyra_vector_83:
push 0
push 83
jmp veyra_common
veyra_vector_84:
push 0
push 84
jmp veyra_common
veyra_vector_85:
push 0
push 85
jmp veyra_common
veyra_vector_86:
push 0
push 86
jmp veyra_common
veyra_vector_87:
push 0
push 87
jmp veyra_common
veyra_vector_88:
push 0
push 88
jmp veyra_common
veyra_vector_89:
push 0
push 89
jmp veyra_common
veyra_vector_90:
push 0
push 90
jmp veyra_common
veyra_vector_91:
push 0
push 91
jmp veyra_common
veyra_vector_92:
push 0
push 92
jmp veyra_common
veyra_vector_93:
push 0
push 93
jmp veyra_common
veyra_vector_94:
push 0
push 94
jmp veyra_common
veyra_vector_95:
push 0
push 95
jmp veyra_common
veyra_vector_96:
push 0
push 96
jmp veyra_common
veyra_vector_97:
push 0
push 97
jmp veyra_common
veyra_vector_98:
push 0
push 98
jmp veyra_common
veyra_vector_99:
push 0
push 99
jmp veyra_common
veyra_vector_100:
push 0
push 100
jmp veyra_common
veyra_vector_101:
push 0
push 101
jmp veyra_common
veyra_vector_102:
push 0
push 102
jmp veyra_common
veyra_vector_103:
push 0
push 103
jmp veyra_common
veyra_vector_104:
push 0
push 104
jmp veyra_common
veyra_vector_105:
push 0
push 105
jmp veyra_common
veyra_vector_106:
push 0
push 106
jmp veyra_common
veyra_vector_107:
push 0
push 107
jmp veyra_common
veyra_vector_108:
push 0
push 108
jmp veyra_common
veyra_vector_109:
push 0
push 109
jmp veyra_common
veyra_vector_110:
push 0
push 110
jmp veyra_common
veyra_vector_111:
push 0
push 111
jmp veyra_common
veyra_vector_112:
push 0
push 112
jmp veyra_common
veyra_vector_113:
push 0
push 113
jmp veyra_common
veyra_vector_114:
push 0
push 114
jmp veyra_common
veyra_vector_115:
push 0
push 115
jmp veyra_common
veyra_vector_116:
push 0
push 116
jmp veyra_common
veyra_vector_117:
push 0
push 117
jmp veyra_common
veyra_vector_118:
push 0
push 118
jmp veyra_common
veyra_vector_119:
push 0
push 119
jmp veyra_common
veyra_vector_120:
push 0
push 120
jmp veyra_common
veyra_vector_121:
push 0
push 121
jmp veyra_common
veyra_vector_122:
push 0
push 122
jmp veyra_common
veyra_vector_123:
push 0
push 123
jmp veyra_common
veyra_vector_124:
push 0
push 124
jmp veyra_common
veyra_vector_125:
push 0
push 125
jmp veyra_common
veyra_vector_126:
push 0
push 126
jmp veyra_common
veyra_vector_127:
push 0
push 127
jmp veyra_common
veyra_vector_128:
push 0
push 128
jmp veyra_common
veyra_vector_129:
push 0
push 129
jmp veyra_common
veyra_vector_130:
push 0
push 130
jmp veyra_common
veyra_vector_131:
push 0
push 131
jmp veyra_common
veyra_vector_132:
push 0
push 132
jmp veyra_common
veyra_vector_133:
push 0
push 133
jmp veyra_common
veyra_vector_134:
push 0
push 134
jmp veyra_common
veyra_vector_135:
push 0
push 135
jmp veyra_common
veyra_vector_136:
push 0
push 136
jmp veyra_common
veyra_vector_137:
push 0
push 137
jmp veyra_common
veyra_vector_138:
push 0
push 138
jmp veyra_common
veyra_vector_139:
push 0
push 139
jmp veyra_common
veyra_vector_140:
push 0
push 140
jmp veyra_common
veyra_vector_141:
push 0
push 141
jmp veyra_common
veyra_vector_142:
push 0
push 142
jmp veyra_common
veyra_vector_143:
push 0
push 143
jmp veyra_common
veyra_vector_144:
push 0
push 144
jmp veyra_common
veyra_vector_145:
push 0
push 145
jmp veyra_common
veyra_vector_146:
push 0
push 146
jmp veyra_common
veyra_vector_147:
push 0
push 147
jmp veyra_common
veyra_vector_148:
push 0
push 148
jmp veyra_common
veyra_vector_149:
push 0
push 149
jmp veyra_common
veyra_vector_150:
push 0
push 150
jmp veyra_common
veyra_vector_151:
push 0
push 151
jmp veyra_common
veyra_vector_152:
push 0
push 152
jmp veyra_common
veyra_vector_153:
push 0
push 153
jmp veyra_common
veyra_vector_154:
push 0
push 154
jmp veyra_common
veyra_vector_155:
push 0
push 155
jmp veyra_common
veyra_vector_156:
push 0
push 156
jmp veyra_common
veyra_vector_157:
push 0
push 157
jmp veyra_common
veyra_vector_158:
push 0
push 158
jmp veyra_common
veyra_vector_159:
push 0
push 159
jmp veyra_common
veyra_vector_160:
push 0
push 160
jmp veyra_common
veyra_vector_161:
push 0
push 161
jmp veyra_common
veyra_vector_162:
push 0
push 162
jmp veyra_common
veyra_vector_163:
push 0
push 163
jmp veyra_common
veyra_vector_164:
push 0
push 164
jmp veyra_common
veyra_vector_165:
push 0
push 165
jmp veyra_common
veyra_vector_166:
push 0
push 166
jmp veyra_common
veyra_vector_167:
push 0
push 167
jmp veyra_common
veyra_vector_168:
push 0
push 168
jmp veyra_common
veyra_vector_169:
push 0
push 169
jmp veyra_common
veyra_vector_170:
push 0
push 170
jmp veyra_common
veyra_vector_171:
push 0
push 171
jmp veyra_common
veyra_vector_172:
push 0
push 172
jmp veyra_common
veyra_vector_173:
push 0
push 173
jmp veyra_common
veyra_vector_174:
push 0
push 174
jmp veyra_common
veyra_vector_175:
push 0
push 175
jmp veyra_common
veyra_vector_176:
push 0
push 176
jmp veyra_common
veyra_vector_177:
push 0
push 177
jmp veyra_common
veyra_vector_178:
push 0
push 178
jmp veyra_common
veyra_vector_179:
push 0
push 179
jmp veyra_common
veyra_vector_180:
push 0
push 180
jmp veyra_common
veyra_vector_181:
push 0
push 181
jmp veyra_common
veyra_vector_182:
push 0
push 182
jmp veyra_common
veyra_vector_183:
push 0
push 183
jmp veyra_common
veyra_vector_184:
push 0
push 184
jmp veyra_common
veyra_vector_185:
push 0
push 185
jmp veyra_common
veyra_vector_186:
push 0
push 186
jmp veyra_common
veyra_vector_187:
push 0
push 187
jmp veyra_common
veyra_vector_188:
push 0
push 188
jmp veyra_common
veyra_vector_189:
push 0
push 189
jmp veyra_common
veyra_vector_190:
push 0
push 190
jmp veyra_common
veyra_vector_191:
push 0
push 191
jmp veyra_common
veyra_vector_192:
push 0
push 192
jmp veyra_common
veyra_vector_193:
push 0
push 193
jmp veyra_common
veyra_vector_194:
push 0
push 194
jmp veyra_common
veyra_vector_195:
push 0
push 195
jmp veyra_common
veyra_vector_196:
push 0
push 196
jmp veyra_common
veyra_vector_197:
push 0
push 197
jmp veyra_common
veyra_vector_198:
push 0
push 198
jmp veyra_common
veyra_vector_199:
push 0
push 199
jmp veyra_common
veyra_vector_200:
push 0
push 200
jmp veyra_common
veyra_vector_201:
push 0
push 201
jmp veyra_common
veyra_vector_202:
push 0
push 202
jmp veyra_common
veyra_vector_203:
push 0
push 203
jmp veyra_common
veyra_vector_204:
push 0
push 204
jmp veyra_common
veyra_vector_205:
push 0
push 205
jmp veyra_common
veyra_vector_206:
push 0
push 206
jmp veyra_common
veyra_vector_207:
push 0
push 207
jmp veyra_common
veyra_vector_208:
push 0
push 208
jmp veyra_common
veyra_vector_209:
push 0
push 209
jmp veyra_common
veyra_vector_210:
push 0
push 210
jmp veyra_common
veyra_vector_211:
push 0
push 211
jmp veyra_common
veyra_vector_212:
push 0
push 212
jmp veyra_common
veyra_vector_213:
push 0
push 213
jmp veyra_common
veyra_vector_214:
push 0
push 214
jmp veyra_common
veyra_vector_215:
push 0
push 215
jmp veyra_common
veyra_vector_216:
push 0
push 216
jmp veyra_common
veyra_vector_217:
push 0
push 217
jmp veyra_common
veyra_vector_218:
push 0
push 218
jmp veyra_common
veyra_vector_219:
push 0
push 219
jmp veyra_common
veyra_vector_220:
push 0
push 220
jmp veyra_common
veyra_vector_221:
push 0
push 221
jmp veyra_common
veyra_vector_222:
push 0
push 222
jmp veyra_common
veyra_vector_223:
push 0
push 223
jmp veyra_common
veyra_vector_224:
push 0
push 224
jmp veyra_common
veyra_vector_225:
push 0
push 225
jmp veyra_common
veyra_vector_226:
push 0
push 226
jmp veyra_common
veyra_vector_227:
push 0
push 227
jmp veyra_common
veyra_vector_228:
push 0
push 228
jmp veyra_common
veyra_vector_229:
push 0
push 229
jmp veyra_common
veyra_vector_230:
push 0
push 230
jmp veyra_common
veyra_vector_231:
push 0
push 231
jmp veyra_common
veyra_vector_232:
push 0
push 232
jmp veyra_common
veyra_vector_233:
push 0
push 233
jmp veyra_common
veyra_vector_234:
push 0
push 234
jmp veyra_common
veyra_vector_235:
push 0
push 235
jmp veyra_common
veyra_vector_236:
push 0
push 236
jmp veyra_common
veyra_vector_237:
push 0
push 237
jmp veyra_common
veyra_vector_238:
push 0
push 238
jmp veyra_common
veyra_vector_239:
push 0
push 239
jmp veyra_common
veyra_vector_240:
push 0
push 240
jmp veyra_common
veyra_vector_241:
push 0
push 241
jmp veyra_common
veyra_vector_242:
push 0
push 242
jmp veyra_common
veyra_vector_243:
push 0
push 243
jmp veyra_common
veyra_vector_244:
push 0
push 244
jmp veyra_common
veyra_vector_245:
push 0
push 245
jmp veyra_common
veyra_vector_246:
push 0
push 246
jmp veyra_common
veyra_vector_247:
push 0
push 247
jmp veyra_common
veyra_vector_248:
push 0
push 248
jmp veyra_common
veyra_vector_249:
push 0
push 249
jmp veyra_common
veyra_vector_250:
push 0
push 250
jmp veyra_common
veyra_vector_251:
push 0
push 251
jmp veyra_common
veyra_vector_252:
push 0
push 252
jmp veyra_common
veyra_vector_253:
push 0
push 253
jmp veyra_common
veyra_vector_254:
push 0
push 254
jmp veyra_common
veyra_vector_255:
push 0
push 255
jmp veyra_common
.globl veyra_common
veyra_common:
cld
mov rcx, [rsp]
mov rdx, [rsp + 16]
mov r8, [rsp + 8]
and rsp, -16
sub rsp, 32
call {handler}
ud2
.section .rdata,"dr"
.p2align 3
.globl veyra_vectors
veyra_vectors:
.quad veyra_vector_0
.quad veyra_vector_1
.quad veyra_vector_2
.quad veyra_vector_3
.quad veyra_vector_4
.quad veyra_vector_5
.quad veyra_vector_6
.quad veyra_vector_7
.quad veyra_vector_8
.quad veyra_vector_9
.quad veyra_vector_10
.quad veyra_vector_11
.quad veyra_vector_12
.quad veyra_vector_13
.quad veyra_vector_14
.quad veyra_vector_15
.quad veyra_vector_16
.quad veyra_vector_17
.quad veyra_vector_18
.quad veyra_vector_19
.quad veyra_vector_20
.quad veyra_vector_21
.quad veyra_vector_22
.quad veyra_vector_23
.quad veyra_vector_24
.quad veyra_vector_25
.quad veyra_vector_26
.quad veyra_vector_27
.quad veyra_vector_28
.quad veyra_vector_29
.quad veyra_vector_30
.quad veyra_vector_31
.quad veyra_vector_32
.quad veyra_vector_33
.quad veyra_vector_34
.quad veyra_vector_35
.quad veyra_vector_36
.quad veyra_vector_37
.quad veyra_vector_38
.quad veyra_vector_39
.quad veyra_vector_40
.quad veyra_vector_41
.quad veyra_vector_42
.quad veyra_vector_43
.quad veyra_vector_44
.quad veyra_vector_45
.quad veyra_vector_46
.quad veyra_vector_47
.quad veyra_vector_48
.quad veyra_vector_49
.quad veyra_vector_50
.quad veyra_vector_51
.quad veyra_vector_52
.quad veyra_vector_53
.quad veyra_vector_54
.quad veyra_vector_55
.quad veyra_vector_56
.quad veyra_vector_57
.quad veyra_vector_58
.quad veyra_vector_59
.quad veyra_vector_60
.quad veyra_vector_61
.quad veyra_vector_62
.quad veyra_vector_63
.quad veyra_vector_64
.quad veyra_vector_65
.quad veyra_vector_66
.quad veyra_vector_67
.quad veyra_vector_68
.quad veyra_vector_69
.quad veyra_vector_70
.quad veyra_vector_71
.quad veyra_vector_72
.quad veyra_vector_73
.quad veyra_vector_74
.quad veyra_vector_75
.quad veyra_vector_76
.quad veyra_vector_77
.quad veyra_vector_78
.quad veyra_vector_79
.quad veyra_vector_80
.quad veyra_vector_81
.quad veyra_vector_82
.quad veyra_vector_83
.quad veyra_vector_84
.quad veyra_vector_85
.quad veyra_vector_86
.quad veyra_vector_87
.quad veyra_vector_88
.quad veyra_vector_89
.quad veyra_vector_90
.quad veyra_vector_91
.quad veyra_vector_92
.quad veyra_vector_93
.quad veyra_vector_94
.quad veyra_vector_95
.quad veyra_vector_96
.quad veyra_vector_97
.quad veyra_vector_98
.quad veyra_vector_99
.quad veyra_vector_100
.quad veyra_vector_101
.quad veyra_vector_102
.quad veyra_vector_103
.quad veyra_vector_104
.quad veyra_vector_105
.quad veyra_vector_106
.quad veyra_vector_107
.quad veyra_vector_108
.quad veyra_vector_109
.quad veyra_vector_110
.quad veyra_vector_111
.quad veyra_vector_112
.quad veyra_vector_113
.quad veyra_vector_114
.quad veyra_vector_115
.quad veyra_vector_116
.quad veyra_vector_117
.quad veyra_vector_118
.quad veyra_vector_119
.quad veyra_vector_120
.quad veyra_vector_121
.quad veyra_vector_122
.quad veyra_vector_123
.quad veyra_vector_124
.quad veyra_vector_125
.quad veyra_vector_126
.quad veyra_vector_127
.quad veyra_vector_128
.quad veyra_vector_129
.quad veyra_vector_130
.quad veyra_vector_131
.quad veyra_vector_132
.quad veyra_vector_133
.quad veyra_vector_134
.quad veyra_vector_135
.quad veyra_vector_136
.quad veyra_vector_137
.quad veyra_vector_138
.quad veyra_vector_139
.quad veyra_vector_140
.quad veyra_vector_141
.quad veyra_vector_142
.quad veyra_vector_143
.quad veyra_vector_144
.quad veyra_vector_145
.quad veyra_vector_146
.quad veyra_vector_147
.quad veyra_vector_148
.quad veyra_vector_149
.quad veyra_vector_150
.quad veyra_vector_151
.quad veyra_vector_152
.quad veyra_vector_153
.quad veyra_vector_154
.quad veyra_vector_155
.quad veyra_vector_156
.quad veyra_vector_157
.quad veyra_vector_158
.quad veyra_vector_159
.quad veyra_vector_160
.quad veyra_vector_161
.quad veyra_vector_162
.quad veyra_vector_163
.quad veyra_vector_164
.quad veyra_vector_165
.quad veyra_vector_166
.quad veyra_vector_167
.quad veyra_vector_168
.quad veyra_vector_169
.quad veyra_vector_170
.quad veyra_vector_171
.quad veyra_vector_172
.quad veyra_vector_173
.quad veyra_vector_174
.quad veyra_vector_175
.quad veyra_vector_176
.quad veyra_vector_177
.quad veyra_vector_178
.quad veyra_vector_179
.quad veyra_vector_180
.quad veyra_vector_181
.quad veyra_vector_182
.quad veyra_vector_183
.quad veyra_vector_184
.quad veyra_vector_185
.quad veyra_vector_186
.quad veyra_vector_187
.quad veyra_vector_188
.quad veyra_vector_189
.quad veyra_vector_190
.quad veyra_vector_191
.quad veyra_vector_192
.quad veyra_vector_193
.quad veyra_vector_194
.quad veyra_vector_195
.quad veyra_vector_196
.quad veyra_vector_197
.quad veyra_vector_198
.quad veyra_vector_199
.quad veyra_vector_200
.quad veyra_vector_201
.quad veyra_vector_202
.quad veyra_vector_203
.quad veyra_vector_204
.quad veyra_vector_205
.quad veyra_vector_206
.quad veyra_vector_207
.quad veyra_vector_208
.quad veyra_vector_209
.quad veyra_vector_210
.quad veyra_vector_211
.quad veyra_vector_212
.quad veyra_vector_213
.quad veyra_vector_214
.quad veyra_vector_215
.quad veyra_vector_216
.quad veyra_vector_217
.quad veyra_vector_218
.quad veyra_vector_219
.quad veyra_vector_220
.quad veyra_vector_221
.quad veyra_vector_222
.quad veyra_vector_223
.quad veyra_vector_224
.quad veyra_vector_225
.quad veyra_vector_226
.quad veyra_vector_227
.quad veyra_vector_228
.quad veyra_vector_229
.quad veyra_vector_230
.quad veyra_vector_231
.quad veyra_vector_232
.quad veyra_vector_233
.quad veyra_vector_234
.quad veyra_vector_235
.quad veyra_vector_236
.quad veyra_vector_237
.quad veyra_vector_238
.quad veyra_vector_239
.quad veyra_vector_240
.quad veyra_vector_241
.quad veyra_vector_242
.quad veyra_vector_243
.quad veyra_vector_244
.quad veyra_vector_245
.quad veyra_vector_246
.quad veyra_vector_247
.quad veyra_vector_248
.quad veyra_vector_249
.quad veyra_vector_250
.quad veyra_vector_251
.quad veyra_vector_252
.quad veyra_vector_253
.quad veyra_vector_254
.quad veyra_vector_255
"#,
    handler = sym exception
);
extern "C" { static veyra_vectors: [usize; 256]; fn veyra_common(); }
// Addresses of the actual linked early exception machinery; no execution.
pub unsafe fn continuity_symbols()->[u64;4] {
    [core::ptr::addr_of!(veyra_vectors) as u64,veyra_common as *const () as u64,
     exception as *const () as u64,report as *const () as u64]
}

extern "win64" fn exception(vector: u64, rip: u64, error: u64) -> ! {
    let cause = match vector { 0=>"DIVIDE ERROR", 1=>"DEBUG", 2=>"NMI", 3=>"BREAKPOINT", 4=>"OVERFLOW", 5=>"BOUND RANGE", 6=>"INVALID OPCODE", 7=>"DEVICE NOT AVAILABLE", 8=>"DOUBLE FAULT", 10=>"INVALID TSS", 11=>"SEGMENT NOT PRESENT", 12=>"STACK FAULT", 13=>"GENERAL PROTECTION", 14=>"PAGE FAULT", 16=>"X87 ERROR", 17=>"ALIGNMENT CHECK", 18=>"MACHINE CHECK", 19=>"SIMD ERROR", 21=>"CONTROL PROTECTION", _=>"UNHANDLED VECTOR" };
    log(Error, "idt", format_args!("vector={} error={:#x}", vector, error));
    if vector == 14 {
        let cr2: u64;
        unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags)); }
        log(Error, "pagefault", format_args!("address={:#018x} present={} write={} user={} reserved={} instruction={} pkey={} shadow_stack={}", cr2, error&1!=0, error&2!=0, error&4!=0, error&8!=0, error&16!=0, error&32!=0, error&64!=0));
    }
    if matches!(vector, 10..=13) {
        log(Error, "selector", format_args!("external={} idt={} ldt={} index={}", error&1!=0, error&2!=0, error&4!=0, (error>>3)&0x1fff));
    }
    report("CPU EXCEPTION", format_args!("VECTOR {} / {}", vector, cause), format_args!("SAVED RIP 0X{:016X}", rip))
}

#[repr(C, packed)]
struct Idtr {
    limit: u16,
    base: u64,
}
#[repr(align(16))]
struct Table([u128; 256]);
static mut IDT: Table = Table([0; 256]);

// Called once on the bootstrap CPU with interrupts disabled after EFI exit.
pub unsafe fn install() {
    install_gdt();
    let cs: u16 = 8;
    for n in 0..256 {
        let handler = veyra_vectors[n];
        let addr = handler as u128;
        IDT.0[n] =
            (addr & 0xffff) | ((cs as u128) << 16) | (0x8eu128 << 40) | (if n == 8 {1u128 << 32} else {0}) | ((addr & !0xffff) << 32);
    }
    let idtr = Idtr {
        limit: 4095,
        base: core::ptr::addr_of!(IDT) as u64,
    };
    asm!("lidt [{}]",in(reg)&idtr,options(nostack));
}

#[repr(C, align(16))]
struct EmergencyStack([u8; 16384]);
static mut EMERGENCY_STACK: EmergencyStack = EmergencyStack([0; 16384]);
#[repr(C, packed)]
struct TaskState {
    reserved0: u32,
    rsp: [u64; 3],
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    iomap: u16,
}
pub fn resource_specs()->[crate::resources::Spec;4] {
    use crate::resources::{Kind,Spec};
    use core::{mem::size_of,ptr::addr_of};
    [Spec::new(Kind::Emergency,addr_of!(EMERGENCY_STACK) as u64,size_of::<EmergencyStack>() as u64),
     Spec::new(Kind::Idt,addr_of!(IDT) as u64,size_of::<Table>() as u64),
     Spec::new(Kind::Gdt,addr_of!(GDT) as u64,size_of::<[u64;5]>() as u64),
     Spec::new(Kind::Tss,addr_of!(TSS) as u64,size_of::<TaskState>() as u64)]
}
pub fn stack_info() {
    let base = core::ptr::addr_of!(EMERGENCY_STACK) as u64;
    let top = base + 16384;
    log(crate::Info,"stack",format_args!("emergency base={:#x} top={:#x} bytes=16384 TSS size={} active=true",base,top,core::mem::size_of::<TaskState>()));
}
const _: [();104] = [();core::mem::size_of::<TaskState>()];

static mut GDT: [u64; 5] = [0, 0x00af9a000000ffff, 0x00cf92000000ffff, 0, 0];
static mut TSS: TaskState = TaskState { reserved0:0, rsp:[0;3], reserved1:0, ist:[0;7], reserved2:0, reserved3:0, iomap:104 };
unsafe fn install_gdt() {
    let top = core::ptr::addr_of!(EMERGENCY_STACK) as u64 + 16384;
    core::ptr::addr_of_mut!(TSS.ist).cast::<u64>().write_unaligned(top);
    let base = core::ptr::addr_of!(TSS) as u64;
    GDT[3] = 103 | ((base & 0xffffff) << 16) | (0x89u64 << 40) | (((base >> 24) & 0xff) << 56);
    GDT[4] = base >> 32;
    let gdtr = Idtr { limit:39, base:core::ptr::addr_of!(GDT) as u64 };
    asm!("lgdt [{}]", in(reg) &gdtr, options(nostack));
    asm!("push 8", "lea rax, [rip + 2f]", "push rax", "retfq", "2:", "mov ax, 16", "mov ss, ax", "mov ds, ax", "mov es, ax", "mov ax, 24", "ltr ax", out("rax") _);
}
