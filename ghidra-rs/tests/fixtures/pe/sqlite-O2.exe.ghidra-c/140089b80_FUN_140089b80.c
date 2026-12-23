
void FUN_140089b80(longlong *param_1,longlong param_2,int param_3,int param_4,int param_5,
                  int param_6,int param_7,undefined8 *param_8)

{
  ulonglong *puVar1;
  longlong lVar2;
  char *pcVar3;
  longlong lVar4;
  char *pcVar5;
  int iVar6;
  longlong lVar7;
  ulonglong uVar8;
  
  lVar2 = *param_1;
  pcVar3 = (char *)FUN_14001cfd0(lVar2,0x48);
  if (pcVar3 != (char *)0x0) {
    pcVar3[0] = '\0';
    pcVar3[1] = '\0';
    pcVar3[2] = '\0';
    pcVar3[3] = '\0';
    pcVar3[4] = '\0';
    pcVar3[5] = '\0';
    pcVar3[6] = '\0';
    pcVar3[7] = '\0';
    pcVar3[8] = '\0';
    pcVar3[9] = '\0';
    pcVar3[10] = '\0';
    pcVar3[0xb] = '\0';
    pcVar3[0xc] = '\0';
    pcVar3[0xd] = '\0';
    pcVar3[0xe] = '\0';
    pcVar3[0xf] = '\0';
    pcVar3[0x30] = '\0';
    pcVar3[0x31] = '\0';
    pcVar3[0x32] = '\0';
    pcVar3[0x33] = '\0';
    pcVar3[0x34] = '\0';
    pcVar3[0x35] = '\0';
    pcVar3[0x36] = '\0';
    pcVar3[0x37] = '\0';
    pcVar3[0x38] = '\0';
    pcVar3[0x39] = '\0';
    pcVar3[0x3a] = '\0';
    pcVar3[0x3b] = '\0';
    pcVar3[0x3c] = '\0';
    pcVar3[0x3d] = '\0';
    pcVar3[0x3e] = '\0';
    pcVar3[0x3f] = '\0';
    pcVar3[0x20] = '\0';
    pcVar3[0x21] = '\0';
    pcVar3[0x22] = '\0';
    pcVar3[0x23] = '\0';
    pcVar3[0x24] = '\0';
    pcVar3[0x25] = '\0';
    pcVar3[0x26] = '\0';
    pcVar3[0x27] = '\0';
    pcVar3[0x28] = '\0';
    pcVar3[0x29] = '\0';
    pcVar3[0x2a] = '\0';
    pcVar3[0x2b] = '\0';
    pcVar3[0x2c] = '\0';
    pcVar3[0x2d] = '\0';
    pcVar3[0x2e] = '\0';
    pcVar3[0x2f] = '\0';
    pcVar3[0x10] = '\0';
    pcVar3[0x11] = '\0';
    pcVar3[0x12] = '\0';
    pcVar3[0x13] = '\0';
    pcVar3[0x14] = '\0';
    pcVar3[0x15] = '\0';
    pcVar3[0x16] = '\0';
    pcVar3[0x17] = '\0';
    pcVar3[0x18] = '\0';
    pcVar3[0x19] = '\0';
    pcVar3[0x1a] = '\0';
    pcVar3[0x1b] = '\0';
    pcVar3[0x1c] = '\0';
    pcVar3[0x1d] = '\0';
    pcVar3[0x1e] = '\0';
    pcVar3[0x1f] = '\0';
    pcVar3[0x40] = '\0';
    pcVar3[0x41] = '\0';
    pcVar3[0x42] = '\0';
    pcVar3[0x43] = '\0';
    pcVar3[0x44] = '\0';
    pcVar3[0x45] = '\0';
    pcVar3[0x46] = '\0';
    pcVar3[0x47] = '\0';
    *pcVar3 = -0x5a;
    pcVar3[0x32] = -1;
    pcVar3[0x33] = -1;
    pcVar3[0x28] = '\x01';
    pcVar3[0x29] = '\0';
    pcVar3[0x2a] = '\0';
    pcVar3[0x2b] = '\0';
    lVar4 = (longlong)param_3 * 0x70;
    lVar7 = *(longlong *)(param_2 + 0x28 + lVar4);
    *(longlong *)(pcVar3 + 0x40) = lVar7;
    *(undefined4 *)(pcVar3 + 0x2c) = *(undefined4 *)(param_2 + 0x4c + lVar4);
    if (param_4 == *(short *)(lVar7 + 0x34)) {
      pcVar3[0x30] = -1;
      pcVar3[0x31] = -1;
    }
    else {
      *(short *)(pcVar3 + 0x30) = (short)param_4;
      if (((*(byte *)(lVar7 + 0x30) & 0x60) == 0) ||
         ((*(byte *)(*(longlong *)(lVar7 + 8) + 0x12 + (longlong)param_4 * 0x18) & 0x60) == 0)) {
        iVar6 = 0x3f;
        if (param_4 < 0x3f) {
          iVar6 = param_4;
        }
        puVar1 = (ulonglong *)(lVar4 + param_2 + 0x60);
        *puVar1 = *puVar1 | 1L << ((byte)iVar6 & 0x3f);
      }
      else {
        uVar8 = ~(-1L << ((byte)*(short *)(lVar7 + 0x36) & 0x3f));
        if (0x3f < *(short *)(lVar7 + 0x36)) {
          uVar8 = 0xffffffffffffffff;
        }
        *(ulonglong *)(lVar4 + param_2 + 0x60) = uVar8;
      }
    }
  }
  pcVar5 = (char *)FUN_14001cfd0(lVar2,0x48);
  if (pcVar5 != (char *)0x0) {
    pcVar5[0] = '\0';
    pcVar5[1] = '\0';
    pcVar5[2] = '\0';
    pcVar5[3] = '\0';
    pcVar5[4] = '\0';
    pcVar5[5] = '\0';
    pcVar5[6] = '\0';
    pcVar5[7] = '\0';
    pcVar5[8] = '\0';
    pcVar5[9] = '\0';
    pcVar5[10] = '\0';
    pcVar5[0xb] = '\0';
    pcVar5[0xc] = '\0';
    pcVar5[0xd] = '\0';
    pcVar5[0xe] = '\0';
    pcVar5[0xf] = '\0';
    pcVar5[0x30] = '\0';
    pcVar5[0x31] = '\0';
    pcVar5[0x32] = '\0';
    pcVar5[0x33] = '\0';
    pcVar5[0x34] = '\0';
    pcVar5[0x35] = '\0';
    pcVar5[0x36] = '\0';
    pcVar5[0x37] = '\0';
    pcVar5[0x38] = '\0';
    pcVar5[0x39] = '\0';
    pcVar5[0x3a] = '\0';
    pcVar5[0x3b] = '\0';
    pcVar5[0x3c] = '\0';
    pcVar5[0x3d] = '\0';
    pcVar5[0x3e] = '\0';
    pcVar5[0x3f] = '\0';
    pcVar5[0x20] = '\0';
    pcVar5[0x21] = '\0';
    pcVar5[0x22] = '\0';
    pcVar5[0x23] = '\0';
    pcVar5[0x24] = '\0';
    pcVar5[0x25] = '\0';
    pcVar5[0x26] = '\0';
    pcVar5[0x27] = '\0';
    pcVar5[0x28] = '\0';
    pcVar5[0x29] = '\0';
    pcVar5[0x2a] = '\0';
    pcVar5[0x2b] = '\0';
    pcVar5[0x2c] = '\0';
    pcVar5[0x2d] = '\0';
    pcVar5[0x2e] = '\0';
    pcVar5[0x2f] = '\0';
    pcVar5[0x10] = '\0';
    pcVar5[0x11] = '\0';
    pcVar5[0x12] = '\0';
    pcVar5[0x13] = '\0';
    pcVar5[0x14] = '\0';
    pcVar5[0x15] = '\0';
    pcVar5[0x16] = '\0';
    pcVar5[0x17] = '\0';
    pcVar5[0x18] = '\0';
    pcVar5[0x19] = '\0';
    pcVar5[0x1a] = '\0';
    pcVar5[0x1b] = '\0';
    pcVar5[0x1c] = '\0';
    pcVar5[0x1d] = '\0';
    pcVar5[0x1e] = '\0';
    pcVar5[0x1f] = '\0';
    pcVar5[0x40] = '\0';
    pcVar5[0x41] = '\0';
    pcVar5[0x42] = '\0';
    pcVar5[0x43] = '\0';
    pcVar5[0x44] = '\0';
    pcVar5[0x45] = '\0';
    pcVar5[0x46] = '\0';
    pcVar5[0x47] = '\0';
    *pcVar5 = -0x5a;
    pcVar5[0x32] = -1;
    pcVar5[0x33] = -1;
    pcVar5[0x28] = '\x01';
    pcVar5[0x29] = '\0';
    pcVar5[0x2a] = '\0';
    pcVar5[0x2b] = '\0';
    lVar7 = (longlong)param_5 * 0x70;
    lVar2 = *(longlong *)(param_2 + 0x28 + lVar7);
    *(longlong *)(pcVar5 + 0x40) = lVar2;
    *(undefined4 *)(pcVar5 + 0x2c) = *(undefined4 *)(param_2 + 0x4c + lVar7);
    if (param_6 == *(short *)(lVar2 + 0x34)) {
      pcVar5[0x30] = -1;
      pcVar5[0x31] = -1;
    }
    else {
      *(short *)(pcVar5 + 0x30) = (short)param_6;
      if (((*(byte *)(lVar2 + 0x30) & 0x60) == 0) ||
         ((*(byte *)(*(longlong *)(lVar2 + 8) + 0x12 + (longlong)param_6 * 0x18) & 0x60) == 0)) {
        iVar6 = 0x3f;
        if (param_6 < 0x3f) {
          iVar6 = param_6;
        }
        puVar1 = (ulonglong *)(lVar7 + param_2 + 0x60);
        *puVar1 = *puVar1 | 1L << ((byte)iVar6 & 0x3f);
      }
      else {
        uVar8 = ~(-1L << ((byte)*(short *)(lVar2 + 0x36) & 0x3f));
        if (0x3f < *(short *)(lVar2 + 0x36)) {
          uVar8 = 0xffffffffffffffff;
        }
        *(ulonglong *)(lVar7 + param_2 + 0x60) = uVar8;
      }
    }
  }
  pcVar3 = (char *)FUN_14005c270(param_1,0x35,pcVar3,pcVar5);
  if (param_7 != 0 && pcVar3 != (char *)0x0) {
    pcVar3[4] = pcVar3[4] | 1;
    *(undefined4 *)(pcVar3 + 0x34) = *(undefined4 *)(pcVar5 + 0x2c);
  }
  pcVar3 = FUN_140068ef0(param_1,(char *)*param_8,pcVar3);
  *param_8 = pcVar3;
  return;
}

