
void sqlite3NestedParse(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                       undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                       long *param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
                       undefined8 param_13,undefined8 param_14,undefined1 param_15)

{
  undefined4 uVar1;
  long lVar2;
  char in_AL;
  long lVar3;
  ulong uVar4;
  undefined8 *puVar5;
  long in_FS_OFFSET;
  byte bVar6;
  long local_188;
  undefined4 local_180;
  undefined4 local_17c;
  undefined1 *local_178;
  undefined1 *local_170;
  long local_168;
  long lStack_160;
  long local_158;
  long lStack_150;
  long local_148;
  long lStack_140;
  long local_138;
  long lStack_130;
  long local_128;
  long lStack_120;
  long local_118;
  long lStack_110;
  long local_108;
  long lStack_100;
  long local_f8;
  long lStack_f0;
  long local_e8;
  long lStack_e0;
  long local_d8;
  long local_d0;
  undefined1 local_c8 [16];
  undefined8 local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  
  bVar6 = 0;
  if (in_AL != '\0') {
    local_98 = param_1;
    local_88 = param_2;
    local_78 = param_3;
    local_68 = param_4;
    local_58 = param_5;
    local_48 = param_6;
    local_38 = param_7;
    local_28 = param_8;
  }
  local_d0 = *(long *)(in_FS_OFFSET + 0x28);
  local_188 = 0;
  local_b8 = param_11;
  local_b0 = param_12;
  local_a8 = param_13;
  local_a0 = param_14;
  if ((int)param_9[6] == 0) {
    lVar2 = *param_9;
    local_178 = &param_15;
    local_170 = local_c8;
    uVar1 = *(undefined4 *)(lVar2 + 0x2c);
    local_180 = 0x10;
    local_17c = 0x30;
    lVar3 = sqlite3VMPrintf(lVar2,param_10,&local_180);
    if (lVar3 == 0) {
      if (*(char *)(lVar2 + 99) == '\0') {
        *(undefined4 *)(param_9 + 3) = 0x12;
      }
      *(int *)(param_9 + 6) = (int)param_9[6] + 1;
    }
    else {
      local_168 = param_9[0x1f];
      lStack_160 = param_9[0x20];
      *(char *)((long)param_9 + 0x1e) = *(char *)((long)param_9 + 0x1e) + '\x01';
      local_d8 = param_9[0x31];
      local_158 = param_9[0x21];
      lStack_150 = param_9[0x22];
      local_148 = param_9[0x23];
      lStack_140 = param_9[0x24];
      local_138 = param_9[0x25];
      lStack_130 = param_9[0x26];
      local_128 = param_9[0x27];
      lStack_120 = param_9[0x28];
      local_118 = param_9[0x29];
      lStack_110 = param_9[0x2a];
      local_108 = param_9[0x2b];
      lStack_100 = param_9[0x2c];
      local_f8 = param_9[0x2d];
      lStack_f0 = param_9[0x2e];
      local_e8 = param_9[0x2f];
      lStack_e0 = param_9[0x30];
      param_9[0x1f] = 0;
      param_9[0x31] = 0;
      puVar5 = (undefined8 *)((ulong)(param_9 + 0x20) & 0xfffffffffffffff8);
      for (uVar4 = (ulong)(((int)param_9 -
                           (int)(undefined8 *)((ulong)(param_9 + 0x20) & 0xfffffffffffffff8)) + 400U
                          >> 3); uVar4 != 0; uVar4 = uVar4 - 1) {
        *puVar5 = 0;
        puVar5 = puVar5 + (ulong)bVar6 * -2 + 1;
      }
      *(uint *)(lVar2 + 0x2c) = *(uint *)(lVar2 + 0x2c) | 2;
      sqlite3RunParser_constprop_0(param_9,lVar3,&local_188);
      *(undefined4 *)(lVar2 + 0x2c) = uVar1;
      if (local_188 != 0) {
        sqlite3DbFreeNN(lVar2);
      }
      sqlite3DbFreeNN(lVar2,lVar3);
      *(char *)((long)param_9 + 0x1e) = *(char *)((long)param_9 + 0x1e) + -1;
      param_9[0x1f] = local_168;
      param_9[0x20] = lStack_160;
      param_9[0x31] = local_d8;
      param_9[0x21] = local_158;
      param_9[0x22] = lStack_150;
      param_9[0x23] = local_148;
      param_9[0x24] = lStack_140;
      param_9[0x25] = local_138;
      param_9[0x26] = lStack_130;
      param_9[0x27] = local_128;
      param_9[0x28] = lStack_120;
      param_9[0x29] = local_118;
      param_9[0x2a] = lStack_110;
      param_9[0x2b] = local_108;
      param_9[0x2c] = lStack_100;
      param_9[0x2d] = local_f8;
      param_9[0x2e] = lStack_f0;
      param_9[0x2f] = local_e8;
      param_9[0x30] = lStack_e0;
    }
  }
  if (local_d0 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

