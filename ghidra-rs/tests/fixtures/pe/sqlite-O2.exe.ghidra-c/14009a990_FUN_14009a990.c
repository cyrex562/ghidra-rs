
undefined8 * FUN_14009a990(ulonglong *param_1,longlong param_2)

{
  ulonglong uVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  byte *pbVar6;
  uint *puVar7;
  uint uVar8;
  byte *pbVar9;
  ulonglong uVar10;
  
  puVar7 = *(uint **)(param_2 + 0x48);
  if (puVar7 == (uint *)0x0) {
    uVar8 = 0;
  }
  else {
    uVar8 = *puVar7;
  }
  uVar1 = *param_1;
  uVar10 = (ulonglong)(int)(uVar8 * 9 + 10);
  puVar3 = FUN_14001cfd0(uVar1,uVar10 + 0x28);
  if (puVar3 == (undefined8 *)0x0) {
    if ((*(char *)(uVar1 + 99) == '\0') && (*(char *)(uVar1 + 100) == '\0')) {
      *(undefined1 *)(uVar1 + 99) = 1;
      if (0 < *(int *)(uVar1 + 0xe4)) {
        *(undefined4 *)(uVar1 + 0x198) = 1;
      }
      *(int *)(uVar1 + 0x1a0) = *(int *)(uVar1 + 0x1a0) + 1;
      *(undefined2 *)(uVar1 + 0x1a4) = 0;
      if (*(longlong *)(uVar1 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(uVar1 + 0x160) + 0x18) = 7;
      }
    }
  }
  else {
    puVar3[3] = puVar3 + (longlong)(int)(uVar8 + 2) + 4;
    *(short *)((longlong)puVar3 + 6) = (short)uVar8 + 1;
    *(short *)(puVar3 + 1) = (short)(uVar8 + 2);
    *(undefined1 *)((longlong)puVar3 + 4) = *(undefined1 *)(uVar1 + 0x60);
    puVar3[2] = uVar1;
    *(undefined4 *)puVar3 = 1;
    FUN_1400d1de0((undefined1 (*) [16])(puVar3 + 5),0,uVar10);
    if (0 < (int)uVar8) {
      puVar7 = puVar7 + 2;
      uVar10 = 0;
      do {
        pbVar9 = *(byte **)puVar7;
        if ((pbVar9[5] & 1) == 0) {
          puVar4 = FUN_14009a930(param_1,param_2,(ushort)puVar7[6] - 1);
          if (puVar4 == (undefined8 *)0x0) {
            puVar4 = *(undefined8 **)(uVar1 + 0x10);
          }
          puVar2 = (undefined8 *)*puVar4;
          if (puVar2 != (undefined8 *)0x0) {
            uVar5 = FUN_1400d1d60((longlong)puVar2);
            uVar5 = uVar5 & 0x3fffffff;
            if ((uVar5 != 0) &&
               (pbVar6 = (byte *)FUN_14001cfd0(*param_1,uVar5 + 0x49), pbVar6 != (byte *)0x0)) {
              pbVar6[0] = 0;
              pbVar6[1] = 0;
              pbVar6[2] = 0;
              pbVar6[3] = 0;
              pbVar6[4] = 0;
              pbVar6[5] = 0;
              pbVar6[6] = 0;
              pbVar6[7] = 0;
              pbVar6[8] = 0;
              pbVar6[9] = 0;
              pbVar6[10] = 0;
              pbVar6[0xb] = 0;
              pbVar6[0xc] = 0;
              pbVar6[0xd] = 0;
              pbVar6[0xe] = 0;
              pbVar6[0xf] = 0;
              pbVar6[0x30] = 0;
              pbVar6[0x31] = 0;
              pbVar6[0x32] = 0;
              pbVar6[0x33] = 0;
              pbVar6[0x34] = 0;
              pbVar6[0x35] = 0;
              pbVar6[0x36] = 0;
              pbVar6[0x37] = 0;
              pbVar6[0x38] = 0;
              pbVar6[0x39] = 0;
              pbVar6[0x3a] = 0;
              pbVar6[0x3b] = 0;
              pbVar6[0x3c] = 0;
              pbVar6[0x3d] = 0;
              pbVar6[0x3e] = 0;
              pbVar6[0x3f] = 0;
              pbVar6[0x20] = 0;
              pbVar6[0x21] = 0;
              pbVar6[0x22] = 0;
              pbVar6[0x23] = 0;
              pbVar6[0x24] = 0;
              pbVar6[0x25] = 0;
              pbVar6[0x26] = 0;
              pbVar6[0x27] = 0;
              pbVar6[0x28] = 0;
              pbVar6[0x29] = 0;
              pbVar6[0x2a] = 0;
              pbVar6[0x2b] = 0;
              pbVar6[0x2c] = 0;
              pbVar6[0x2d] = 0;
              pbVar6[0x2e] = 0;
              pbVar6[0x2f] = 0;
              pbVar6[0x10] = 0;
              pbVar6[0x11] = 0;
              pbVar6[0x12] = 0;
              pbVar6[0x13] = 0;
              pbVar6[0x14] = 0;
              pbVar6[0x15] = 0;
              pbVar6[0x16] = 0;
              pbVar6[0x17] = 0;
              pbVar6[0x18] = 0;
              pbVar6[0x19] = 0;
              pbVar6[0x1a] = 0;
              pbVar6[0x1b] = 0;
              pbVar6[0x1c] = 0;
              pbVar6[0x1d] = 0;
              pbVar6[0x1e] = 0;
              pbVar6[0x1f] = 0;
              pbVar6[0x40] = 0;
              pbVar6[0x41] = 0;
              pbVar6[0x42] = 0;
              pbVar6[0x43] = 0;
              pbVar6[0x44] = 0;
              pbVar6[0x45] = 0;
              pbVar6[0x46] = 0;
              pbVar6[0x47] = 0;
              *pbVar6 = 0x70;
              pbVar6[0x32] = 0xff;
              pbVar6[0x33] = 0xff;
              *(byte **)(pbVar6 + 8) = pbVar6 + 0x48;
              FUN_1400d2d90((undefined8 *)(pbVar6 + 0x48),puVar2,uVar5);
              pbVar6[uVar5 + 0x48] = 0;
              pbVar6[0x28] = 1;
              pbVar6[0x29] = 0;
              pbVar6[0x2a] = 0;
              pbVar6[0x2b] = 0;
              *(byte **)(pbVar6 + 0x10) = pbVar9;
              pbVar6[4] = 0;
              pbVar6[5] = 0x11;
              pbVar6[6] = 0;
              pbVar6[7] = 0;
              pbVar9 = pbVar6;
            }
          }
          *(byte **)puVar7 = pbVar9;
        }
        else {
          puVar4 = FUN_140055ee0(param_1,pbVar9);
        }
        puVar3[uVar10 + 4] = puVar4;
        *(char *)(puVar3[3] + uVar10) = (char)puVar7[4];
        uVar10 = uVar10 + 1;
        puVar7 = puVar7 + 8;
      } while (uVar8 != uVar10);
    }
  }
  return puVar3;
}

