
undefined8 pagerOpenSavepoint(long param_1,int param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  int iVar3;
  long lVar4;
  undefined4 *puVar5;
  undefined8 uVar6;
  ulong uVar7;
  undefined4 *puVar8;
  int iVar9;
  
  iVar3 = *(int *)(param_1 + 0x80);
  lVar4 = sqlite3Realloc(*(undefined8 *)(param_1 + 0x78),(long)param_2 * 0x38);
  if (lVar4 == 0) {
    uVar6 = 7;
  }
  else {
    fastMemset((____u8)(lVar4 + (long)iVar3 * 0x38),0,(long)(param_2 - iVar3) * 0x38);
    *(long *)(param_1 + 0x78) = lVar4;
    if (iVar3 < param_2) {
      iVar9 = iVar3 + 1;
      puVar8 = (undefined4 *)(lVar4 + (long)iVar3 * 0x38 + 0x18);
      do {
        uVar1 = *(undefined4 *)(param_1 + 0x20);
        lVar4 = **(long **)(param_1 + 0x50);
        *puVar8 = uVar1;
        if ((lVar4 == 0) || (uVar7 = *(ulong *)(param_1 + 0x60), (long)uVar7 < 1)) {
          uVar7 = (ulong)*(uint *)(param_1 + 0xb8);
        }
        uVar2 = *(undefined4 *)(param_1 + 0x3c);
        *(ulong *)(puVar8 + -6) = uVar7;
        puVar8[1] = uVar2;
        puVar5 = (undefined4 *)sqlite3Malloc(0x200);
        if (puVar5 == (undefined4 *)0x0) {
          *(undefined8 *)(puVar8 + -2) = 0;
          puVar8[2] = 1;
          return 7;
        }
        *puVar5 = uVar1;
        *(undefined8 *)(puVar5 + 0x7e) = 0;
        *(undefined8 *)(puVar5 + 0x7c) = 0;
        *(undefined8 *)(puVar5 + 0x3f) = 0;
        *(undefined8 *)(puVar5 + 0x3d) = 0;
        *(undefined8 *)(puVar5 + 0x3b) = 0;
        *(undefined8 *)(puVar5 + 0x39) = 0;
        *(undefined8 *)(puVar5 + 0x37) = 0;
        *(undefined8 *)(puVar5 + 0x35) = 0;
        *(undefined8 *)(puVar5 + 0x33) = 0;
        *(undefined8 *)(puVar5 + 0x31) = 0;
        *(undefined8 *)(puVar5 + 0x2f) = 0;
        *(undefined8 *)(puVar5 + 0x2d) = 0;
        *(undefined8 *)(puVar5 + 0x2b) = 0;
        *(undefined8 *)(puVar5 + 0x29) = 0;
        *(undefined8 *)(puVar5 + 0x27) = 0;
        *(undefined8 *)(puVar5 + 0x25) = 0;
        *(undefined8 *)(puVar5 + 0x23) = 0;
        *(undefined8 *)(puVar5 + 0x21) = 0;
        *(undefined8 *)(puVar5 + 0x1f) = 0;
        *(undefined8 *)(puVar5 + 0x1d) = 0;
        *(undefined8 *)(puVar5 + 0x1b) = 0;
        *(undefined8 *)(puVar5 + 0x19) = 0;
        *(undefined8 *)(puVar5 + 0x17) = 0;
        *(undefined8 *)(puVar5 + 0x15) = 0;
        *(undefined8 *)(puVar5 + 0x13) = 0;
        *(undefined8 *)(puVar5 + 0x11) = 0;
        *(undefined8 *)(puVar5 + 0xf) = 0;
        *(undefined8 *)(puVar5 + 0xd) = 0;
        *(undefined8 *)(puVar5 + 0xb) = 0;
        *(undefined8 *)(puVar5 + 9) = 0;
        *(undefined8 *)(puVar5 + 7) = 0;
        *(undefined8 *)(puVar5 + 5) = 0;
        *(undefined8 *)(puVar5 + 3) = 0;
        *(undefined8 *)(puVar5 + 1) = 0;
        *(undefined8 *)(puVar5 + 0x47) = 0;
        *(undefined8 *)(puVar5 + 0x45) = 0;
        *(undefined8 *)(puVar5 + 0x4b) = 0;
        *(undefined8 *)(puVar5 + 0x49) = 0;
        *(undefined8 *)(puVar5 + 0x4f) = 0;
        *(undefined8 *)(puVar5 + 0x4d) = 0;
        *(undefined8 *)(puVar5 + 0x53) = 0;
        *(undefined8 *)(puVar5 + 0x51) = 0;
        *(undefined8 *)(puVar5 + 0x57) = 0;
        *(undefined8 *)(puVar5 + 0x55) = 0;
        *(undefined8 *)(puVar5 + 0x5b) = 0;
        *(undefined8 *)(puVar5 + 0x59) = 0;
        *(undefined8 *)(puVar5 + 0x5f) = 0;
        *(undefined8 *)(puVar5 + 0x5d) = 0;
        *(undefined8 *)(puVar5 + 99) = 0;
        *(undefined8 *)(puVar5 + 0x61) = 0;
        *(undefined8 *)(puVar5 + 0x67) = 0;
        *(undefined8 *)(puVar5 + 0x65) = 0;
        *(undefined8 *)(puVar5 + 0x6b) = 0;
        *(undefined8 *)(puVar5 + 0x69) = 0;
        *(undefined8 *)(puVar5 + 0x6f) = 0;
        *(undefined8 *)(puVar5 + 0x6d) = 0;
        *(undefined8 *)(puVar5 + 0x73) = 0;
        *(undefined8 *)(puVar5 + 0x71) = 0;
        *(undefined8 *)(puVar5 + 0x77) = 0;
        *(undefined8 *)(puVar5 + 0x75) = 0;
        *(undefined8 *)(puVar5 + 0x7b) = 0;
        *(undefined8 *)(puVar5 + 0x79) = 0;
        *(undefined8 *)(puVar5 + 0x43) = 0;
        *(undefined8 *)(puVar5 + 0x41) = 0;
        lVar4 = *(long *)(param_1 + 0x120);
        *(undefined4 **)(puVar8 + -2) = puVar5;
        puVar8[2] = 1;
        if (lVar4 != 0) {
          puVar8[3] = *(undefined4 *)(lVar4 + 0x58);
          puVar8[4] = *(undefined4 *)(lVar4 + 0x60);
          puVar8[5] = *(undefined4 *)(lVar4 + 100);
          puVar8[6] = *(undefined4 *)(lVar4 + 0x88);
        }
        *(int *)(param_1 + 0x80) = iVar9;
        iVar9 = iVar9 + 1;
        puVar8 = puVar8 + 0xe;
      } while (iVar9 - param_2 != 1);
    }
    uVar6 = 0;
  }
  return uVar6;
}

