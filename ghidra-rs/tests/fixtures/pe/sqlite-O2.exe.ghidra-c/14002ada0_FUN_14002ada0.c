
uint FUN_14002ada0(longlong param_1,undefined8 param_2,undefined8 param_3,longlong *param_4)

{
  byte bVar1;
  char cVar2;
  undefined1 *puVar3;
  char *pcVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  uint uVar8;
  ulonglong uVar9;
  
  if (*(int *)(param_1 + 0x40) != 0) {
    return 0;
  }
  puVar3 = *(undefined1 **)(param_1 + 0x18);
  pcVar4 = *(char **)(puVar3 + 0x50);
  lVar5 = *(longlong *)(puVar3 + 0x70);
  lVar6 = *(longlong *)(lVar5 + 0x28);
  if (((*(byte *)(lVar5 + 0x34) & 4) == 0) || (*(uint *)(lVar6 + 0x20) < *(uint *)(lVar5 + 0x30))) {
    if (*(uint *)(lVar6 + 0x30) != 0) {
      return *(uint *)(lVar6 + 0x30);
    }
    if (*(uint *)(lVar6 + 0xc0) < *(uint *)(lVar6 + 0xb8)) {
      uVar8 = FUN_14002c000(lVar5);
    }
    else {
      uVar8 = FUN_14002c390(lVar5,lVar5,lVar6,param_4);
    }
  }
  else {
    if (*(int *)(lVar6 + 0x80) == 0) goto LAB_14002ae31;
    uVar8 = FUN_1400225b0(lVar5);
  }
  if (uVar8 != 0) {
    return uVar8;
  }
LAB_14002ae31:
  pcVar4[0] = 'S';
  pcVar4[1] = 'Q';
  pcVar4[2] = 'L';
  pcVar4[3] = 'i';
  pcVar4[4] = 't';
  pcVar4[5] = 'e';
  pcVar4[6] = ' ';
  pcVar4[7] = 'f';
  pcVar4[8] = 'o';
  pcVar4[9] = 'r';
  pcVar4[10] = 'm';
  pcVar4[0xb] = 'a';
  pcVar4[0xc] = 't';
  pcVar4[0xd] = ' ';
  pcVar4[0xe] = '3';
  pcVar4[0xf] = '\0';
  pcVar4[0x10] = *(char *)(param_1 + 0x35);
  pcVar4[0x11] = *(char *)(param_1 + 0x36);
  pcVar4[0x12] = '\x01';
  pcVar4[0x13] = '\x01';
  pcVar4[0x14] = (char)*(undefined4 *)(param_1 + 0x34) - (char)*(undefined4 *)(param_1 + 0x38);
  pcVar4[0x15] = '@';
  pcVar4[0x16] = ' ';
  pcVar4[0x17] = ' ';
  pcVar4[0x18] = '\0';
  pcVar4[0x19] = '\0';
  pcVar4[0x1a] = '\0';
  pcVar4[0x1b] = '\0';
  pcVar4[0x1c] = '\0';
  pcVar4[0x1d] = '\0';
  pcVar4[0x1e] = '\0';
  pcVar4[0x1f] = '\0';
  pcVar4[0x20] = '\0';
  pcVar4[0x21] = '\0';
  pcVar4[0x22] = '\0';
  pcVar4[0x23] = '\0';
  pcVar4[0x24] = '\0';
  pcVar4[0x25] = '\0';
  pcVar4[0x26] = '\0';
  pcVar4[0x27] = '\0';
  pcVar4[0x28] = '\0';
  pcVar4[0x29] = '\0';
  pcVar4[0x2a] = '\0';
  pcVar4[0x2b] = '\0';
  pcVar4[0x2c] = '\0';
  pcVar4[0x2d] = '\0';
  pcVar4[0x2e] = '\0';
  pcVar4[0x2f] = '\0';
  pcVar4[0x30] = '\0';
  pcVar4[0x31] = '\0';
  pcVar4[0x32] = '\0';
  pcVar4[0x33] = '\0';
  pcVar4[0x34] = '\0';
  pcVar4[0x35] = '\0';
  pcVar4[0x36] = '\0';
  pcVar4[0x37] = '\0';
  pcVar4[0x38] = '\0';
  pcVar4[0x39] = '\0';
  pcVar4[0x3a] = '\0';
  pcVar4[0x3b] = '\0';
  pcVar4[0x3c] = '\0';
  pcVar4[0x3d] = '\0';
  pcVar4[0x3e] = '\0';
  pcVar4[0x3f] = '\0';
  pcVar4[0x40] = '\0';
  pcVar4[0x41] = '\0';
  pcVar4[0x42] = '\0';
  pcVar4[0x43] = '\0';
  pcVar4[0x44] = '\0';
  pcVar4[0x45] = '\0';
  pcVar4[0x46] = '\0';
  pcVar4[0x47] = '\0';
  pcVar4[0x48] = '\0';
  pcVar4[0x49] = '\0';
  pcVar4[0x4a] = '\0';
  pcVar4[0x4b] = '\0';
  pcVar4[0x4c] = '\0';
  pcVar4[0x4d] = '\0';
  pcVar4[0x4e] = '\0';
  pcVar4[0x4f] = '\0';
  pcVar4[0x50] = '\0';
  pcVar4[0x51] = '\0';
  pcVar4[0x52] = '\0';
  pcVar4[0x53] = '\0';
  pcVar4[0x54] = '\0';
  pcVar4[0x55] = '\0';
  pcVar4[0x56] = '\0';
  pcVar4[0x57] = '\0';
  pcVar4[0x54] = '\0';
  pcVar4[0x55] = '\0';
  pcVar4[0x56] = '\0';
  pcVar4[0x57] = '\0';
  pcVar4[0x58] = '\0';
  pcVar4[0x59] = '\0';
  pcVar4[0x5a] = '\0';
  pcVar4[0x5b] = '\0';
  pcVar4[0x5c] = '\0';
  pcVar4[0x5d] = '\0';
  pcVar4[0x5e] = '\0';
  pcVar4[0x5f] = '\0';
  pcVar4[0x60] = '\0';
  pcVar4[0x61] = '\0';
  pcVar4[0x62] = '\0';
  pcVar4[99] = '\0';
  lVar5 = *(longlong *)(puVar3 + 0x48);
  lVar6 = *(longlong *)(puVar3 + 0x50);
  bVar1 = puVar3[9];
  uVar9 = (ulonglong)bVar1;
  if ((*(byte *)(lVar5 + 0x28) & 0xc) != 0) {
    FUN_1400d1de0((undefined1 (*) [16])(lVar6 + uVar9),0,
                  (ulonglong)(*(int *)(lVar5 + 0x38) - (uint)bVar1));
  }
  *(undefined1 *)(lVar6 + uVar9) = 0xd;
  *(undefined4 *)(lVar6 + 1 + uVar9) = 0;
  *(undefined1 *)(lVar6 + 7 + uVar9) = 0;
  *(undefined1 *)(lVar6 + 5 + uVar9) = *(undefined1 *)(lVar5 + 0x39);
  *(undefined1 *)(lVar6 + 6 + uVar9) = *(undefined1 *)(lVar5 + 0x38);
  uVar8 = *(uint *)(lVar5 + 0x38);
  *(uint *)(puVar3 + 0x14) = uVar8 - (bVar1 + 8) & 0xffff;
  puVar3[8] = 1;
  puVar3[10] = 0;
  *(code **)(puVar3 + 0x78) = FUN_1400290f0;
  lVar7 = *(longlong *)(puVar3 + 0x48);
  *(undefined2 *)(puVar3 + 1) = 0x101;
  *(code **)(puVar3 + 0x80) = FUN_140029280;
  *(undefined2 *)(puVar3 + 0xe) = *(undefined2 *)(lVar7 + 0x2e);
  *(undefined2 *)(puVar3 + 0x10) = *(undefined2 *)(lVar7 + 0x30);
  puVar3[0xb] = *(undefined1 *)(lVar7 + 0x25);
  *(short *)(puVar3 + 0x12) = (short)(bVar1 + 8);
  *(ulonglong *)(puVar3 + 0x58) = (ulonglong)uVar8 + lVar6;
  *(ulonglong *)(puVar3 + 0x60) = uVar9 + lVar6 + 8;
  *(longlong *)(puVar3 + 0x68) = lVar6;
  puVar3[0xc] = 0;
  *(short *)(puVar3 + 0x1a) = (short)*(undefined4 *)(lVar5 + 0x34) + -1;
  *(undefined2 *)(puVar3 + 0x18) = 0;
  *puVar3 = 1;
  *(byte *)(param_1 + 0x28) = *(byte *)(param_1 + 0x28) | 2;
  cVar2 = *(char *)(param_1 + 0x21);
  pcVar4[0x34] = '\0';
  pcVar4[0x35] = '\0';
  pcVar4[0x36] = '\0';
  pcVar4[0x37] = cVar2;
  cVar2 = *(char *)(param_1 + 0x22);
  pcVar4[0x40] = '\0';
  pcVar4[0x41] = '\0';
  pcVar4[0x42] = '\0';
  pcVar4[0x43] = cVar2;
  *(undefined4 *)(param_1 + 0x40) = 1;
  pcVar4[0x1f] = '\x01';
  return 0;
}

