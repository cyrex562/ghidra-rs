
ulonglong FUN_1400167f0(undefined8 param_1)

{
  ulonglong uVar1;
  uint uVar2;
  float fVar3;
  undefined *puVar4;
  int iVar5;
  float fVar6;
  undefined4 uVar7;
  float fVar8;
  undefined4 uVar9;
  float fVar10;
  
  fVar6 = (float)param_1;
  uVar7 = (undefined4)((ulonglong)param_1 >> 0x20);
  if (!NAN(fVar6)) {
    uVar2 = -((int)fVar6 >> 0x1f);
    fVar3 = ABS(fVar6);
    puVar4 = (undefined *)(ulonglong)(uint)fVar3;
    if ((uint)fVar3 < 0x42aeac50) {
      if ((uint)fVar3 < 0x3eb17219) {
        if ((uint)fVar3 < 0x39000001) {
          fVar6 = fVar6 + 1.0;
          goto LAB_14001694d;
        }
        iVar5 = 0;
        fVar3 = 0.0;
      }
      else {
        if (0x3f851592 < (uint)fVar3) goto LAB_140016898;
        iVar5 = (uVar2 ^ 1) + ((int)fVar6 >> 0x1f);
LAB_1400168b6:
        fVar6 = fVar6 + (float)iVar5 * -0.69314575;
        fVar3 = (float)iVar5 * 1.4286068e-06;
        param_1 = CONCAT44(uVar7,fVar6 - fVar3);
      }
      uVar9 = (undefined4)((ulonglong)param_1 >> 0x20);
      fVar8 = (float)param_1;
      fVar10 = fVar8 - (fVar8 * fVar8 * -0.0027667333 + 0.16666625) * fVar8 * fVar8;
      fVar8 = ((fVar8 * fVar10) / (2.0 - fVar10) - fVar3) + fVar6 + 1.0;
      if (iVar5 != 0) {
        uVar1 = FUN_140016f50(puVar4,iVar5);
        return uVar1;
      }
      goto LAB_140016950;
    }
    if ((uint)fVar3 < 0x7f800001) {
      if ((int)fVar6 < 0 || (uint)fVar3 < 0x42b17218) {
        if ((int)fVar6 < 0) {
          fVar8 = 0.0;
          uVar9 = 0;
          if (0x42cff1b4 < (uint)fVar3) goto LAB_140016950;
        }
LAB_140016898:
        puVar4 = &DAT_1400331e0;
        iVar5 = (int)(fVar6 * 1.442695 + *(float *)(&DAT_1400331e0 + (ulonglong)uVar2 * 4));
        goto LAB_1400168b6;
      }
      fVar6 = fVar6 * 1.7014118e+38;
    }
  }
LAB_14001694d:
  fVar8 = fVar6;
  uVar9 = uVar7;
LAB_140016950:
  return CONCAT44(uVar9,fVar8);
}

