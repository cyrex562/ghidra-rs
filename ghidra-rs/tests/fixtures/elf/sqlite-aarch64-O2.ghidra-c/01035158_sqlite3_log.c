
void sqlite3_log(undefined4 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  code *pcVar1;
  undefined8 uVar2;
  undefined1 *puVar3;
  undefined8 local_1a0;
  undefined8 uStack_198;
  undefined8 local_190;
  undefined8 uStack_188;
  undefined8 local_180;
  undefined8 uStack_178;
  undefined1 *local_150;
  undefined1 *puStack_148;
  undefined8 *puStack_140;
  undefined8 uStack_138;
  undefined1 auStack_122 [210];
  undefined8 local_50;
  undefined1 *local_48;
  undefined4 local_40;
  ulong local_3c;
  undefined2 local_34;
  
  if (DAT_011186c0 != (code *)0x0) {
    puStack_148 = auStack_122 + -0x4e;
    puStack_140 = &local_1a0;
    local_3c = 0;
    local_48 = auStack_122;
    local_50 = 0;
    local_34 = 0;
    local_40 = 0xd2;
    uStack_138 = 0xffffff80ffffffd0;
    local_1a0 = param_3;
    uStack_198 = param_4;
    local_190 = param_5;
    uStack_188 = param_6;
    local_180 = param_7;
    uStack_178 = param_8;
    local_150 = (undefined1 *)register0x00000008;
    sqlite3_str_vappendf(&local_50,param_2,&local_150);
    uVar2 = DAT_011186c8;
    pcVar1 = DAT_011186c0;
    if (((local_48 == (undefined1 *)0x0) || (local_48[local_3c >> 0x20] = 0, (int)local_3c == 0)) ||
       ((local_34._1_1_ >> 2 & 1) != 0)) {
      puVar3 = local_48;
    }
    else {
      puVar3 = (undefined1 *)strAccumFinishRealloc(&local_50);
    }
    (*pcVar1)(uVar2,param_1,puVar3);
  }
  return;
}

