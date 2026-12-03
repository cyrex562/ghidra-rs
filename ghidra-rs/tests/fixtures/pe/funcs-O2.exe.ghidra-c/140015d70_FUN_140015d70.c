
ulonglong FUN_140015d70(void)

{
  double dVar1;
  uint uVar2;
  float fVar3;
  float fVar4;
  undefined4 extraout_XMM0_Db;
  ulonglong uVar5;
  double dVar6;
  
  fVar4 = (float)FUN_140026560();
  fVar3 = ABS(fVar4);
  if ((uint)fVar3 < 0x42fc0001) {
    if (0x33000000 < (uint)fVar3) {
LAB_140015e00:
      uVar2 = (int)(fVar4 + 786432.0) + 8;
      dVar1 = (double)(fVar4 - (fVar4 + 786432.0 + -786432.0));
      dVar6 = *(double *)(&DAT_140031980 + (ulonglong)(uVar2 & 0xf) * 8) * dVar1;
      uVar5 = (ulonglong)
              (uint)(float)((dVar1 * dVar1 * dVar6 *
                             (dVar1 * 0.009618354961276054 + 0.055505409836769104) +
                            *(double *)(&DAT_140031980 + (ulonglong)(uVar2 & 0xf) * 8) +
                            dVar6 * (dVar1 * 0.24022650718688965 + 0.6931471824645996)) *
                           (double)((ulonglong)((uVar2 >> 4) + 0x3ff) << 0x34));
      goto LAB_140015e8c;
    }
    fVar4 = fVar4 + 1.0;
  }
  else {
    uVar5 = CONCAT44(extraout_XMM0_Db,fVar4);
    if (0x7f800000 < (uint)fVar3) goto LAB_140015e8c;
    if ((int)fVar4 < 0x43000000) {
      if (((int)fVar4 < 0) && (0xc315ffff < (uint)fVar4 || SUB42(fVar4,0) != 0)) {
        uVar5 = 0;
        if (0xc315ffff < (uint)fVar4) goto LAB_140015e8c;
      }
      goto LAB_140015e00;
    }
    fVar4 = fVar4 * 1.7014118e+38;
  }
  uVar5 = CONCAT44(extraout_XMM0_Db,fVar4);
LAB_140015e8c:
  uVar5 = FUN_1400258b0(uVar5);
  return uVar5;
}

