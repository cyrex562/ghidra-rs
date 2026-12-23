
uint FUN_00419696(void)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint in_fpscr;
  double in_d0;
  double dVar4;
  double dVar5;
  double dVar6;
  
  uVar2 = (uint)((ulonglong)in_d0 >> 0x20);
  if (NAN(in_d0)) {
LAB_004188c2:
    dVar4 = in_d0;
  }
  else {
    uVar3 = uVar2 & 0x7fffffff;
    iVar1 = (int)uVar2 >> 0x1f;
    if (uVar3 < 0x4086232b) {
      if (0x3fd62e42 < uVar3) {
        if (0x3ff0a2b2 < uVar3) goto LAB_00418944;
        uVar2 = (-iVar1 ^ 1U) + iVar1;
        goto LAB_00418964;
      }
      if (uVar3 < 0x3e300001) {
        dVar4 = in_d0 + 1.0;
        goto LAB_004189f6;
      }
      dVar5 = 0.0;
      uVar2 = 0;
      dVar4 = in_d0;
    }
    else {
      if (0x7ff00000 < uVar3) goto LAB_004188c2;
      if (709.782712893384 < in_d0) {
        dVar4 = in_d0 * 8.98846567431158e+307;
        goto LAB_004189f6;
      }
      if (in_d0 < -708.3964185322641) {
        dVar4 = 0.0;
        if (in_d0 < -745.1332191019411) goto LAB_004189f6;
      }
LAB_00418944:
      uVar2 = (uint)(longlong)(*(double *)(&DAT_00433a00 + iVar1 * -8) + in_d0 * 1.4426950408889634)
      ;
LAB_00418964:
      dVar5 = (double)VectorSignedToFloat(uVar2,(byte)((in_fpscr & 0xfffffff) >> 0x16) & 3);
      in_d0 = in_d0 + dVar5 * -0.6931471803691238;
      dVar5 = dVar5 * 1.9082149292705877e-10;
      dVar4 = in_d0 - dVar5;
    }
    dVar6 = dVar4 * dVar4;
    dVar6 = dVar4 - dVar6 * (dVar6 * (dVar6 * (dVar6 * (dVar6 * 4.1381367970572385e-08 +
                                                       -1.6533902205465252e-06) +
                                              6.613756321437934e-05) + -0.0027777777777015593) +
                            0.16666666666666602);
    dVar4 = in_d0 + ((dVar4 * dVar6) / (2.0 - dVar6) - dVar5) + 1.0;
    if (uVar2 != 0) {
      uVar2 = FUN_00406960(uVar2);
      return uVar2;
    }
  }
LAB_004189f6:
  return SUB84(dVar4,0);
}

