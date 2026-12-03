
i32 rem_pio2(f64 x,f64 (*y) [2])

{
  double *pdVar1;
  i32 iVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint in_fpscr;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  double dVar10;
  double local_38;
  double local_30;
  double local_28 [3];
  
                    /* Unresolved local var: f64[3] tx@[DW_OP_breg13(sp): +8]
                       Unresolved local var: f64[2] ty@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 i@[???]
                       Unresolved local var: u64 ui@[???] */
  uVar5 = (uint)((ulonglong)x >> 0x20);
  uVar4 = uVar5 & 0x7fffffff;
  if (uVar4 < 0x400f6a7b) {
    if ((uVar5 & 0xfffff) != 0x921fb) {
      if (uVar4 < 0x4002d97d) {
        if ((longlong)x < 0) {
          iVar2 = -1;
          dVar10 = DAT_0002ce00;
          dVar6 = DAT_0002cd78;
        }
        else {
          iVar2 = 1;
          dVar10 = DAT_0002cd10;
          dVar6 = DAT_0002cd18;
        }
      }
      else if ((longlong)x < 0) {
        iVar2 = -2;
        dVar10 = DAT_0002cde0;
        dVar6 = DAT_0002cde8;
      }
      else {
        iVar2 = 2;
        dVar10 = DAT_0002cdf0;
        dVar6 = DAT_0002cdf8;
      }
      goto LAB_0002cce8;
    }
LAB_0002c98c:
    dVar6 = DAT_0002cd60 + (double)x * DAT_0002cd58 + DAT_0002cd68;
    dVar10 = (double)x + dVar6 * DAT_0002cd70;
    dVar8 = dVar6 * DAT_0002cd78;
    iVar3 = (int)(longlong)dVar6;
    if (DAT_0002cd80 <= dVar10 - dVar8) {
      if (DAT_0002cd88 < dVar10 - dVar8) {
        iVar3 = iVar3 + 1;
        dVar6 = dVar6 + 1.0;
        dVar10 = (double)x + dVar6 * DAT_0002cd70;
        dVar8 = dVar6 * DAT_0002cd78;
      }
    }
    else {
      iVar3 = iVar3 + -1;
      dVar6 = dVar6 + -1.0;
      dVar10 = (double)x + dVar6 * DAT_0002cd70;
      dVar8 = dVar6 * DAT_0002cd78;
                    /* Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 ui@[???] */
    }
    dVar7 = dVar10 - dVar8;
    (*y)[0] = (f64)dVar7;
    if ((int)((uVar4 >> 0x14) - (((uint)((ulonglong)dVar7 >> 0x20) & 0x7fffffff) >> 0x14)) < 0x11)
    goto LAB_0002ccb4;
    dVar9 = dVar10 - dVar6 * DAT_0002cd90;
    dVar8 = dVar6 * DAT_0002cd98 - ((dVar10 - dVar9) - dVar6 * DAT_0002cd90);
    dVar7 = dVar9 - dVar8;
    (*y)[0] = (f64)dVar7;
    dVar10 = dVar9;
    if ((int)((uVar4 >> 0x14) - (((uint)((ulonglong)dVar7 >> 0x20) & 0x7fffffff) >> 0x14)) < 0x32)
    goto LAB_0002ccb4;
  }
  else {
    if (0x401c463b < uVar4) {
      if (0x413921fa < uVar4) {
        if (0x7fefffff < uVar4) {
          (*y)[0] = (f64)((double)x - (double)x);
          (*y)[1] = (f64)((double)x - (double)x);
          return 0;
        }
        pdVar1 = local_28;
        dVar10 = (double)(((ulonglong)(uVar5 & 0xfffff | 0x41600000) << 0x20) +
                         ((ulonglong)x & 0xffffffff));
        local_38 = (double)VectorSignedToFloat((int)(longlong)dVar10,(byte)(in_fpscr >> 0x16) & 3);
        dVar10 = (dVar10 - local_38) * DAT_0002cd50;
        local_30 = (double)VectorSignedToFloat((int)(longlong)dVar10,(byte)(in_fpscr >> 0x16) & 3);
        local_28[0] = (dVar10 - local_30) * DAT_0002cd50;
        do {
          dVar10 = *pdVar1;
          pdVar1 = pdVar1 + -1;
        } while (dVar10 == 0.0);
        iVar2 = rem_pio2_large((i32)&local_38,(i32)(local_28 + 1),(uVar4 >> 0x14) - 0x416);
        if ((longlong)x < 0) {
          (*y)[0] = (f64)-local_28[1];
          (*y)[1] = (f64)-local_28[2];
          return -iVar2;
        }
        (*y)[0] = (f64)local_28[1];
        (*y)[1] = (f64)local_28[2];
        return iVar2;
      }
      goto LAB_0002c98c;
    }
    if (uVar4 < 0x4015fdbd) {
      if (uVar4 != 0x4012d97c) {
        if ((longlong)x < 0) {
          iVar2 = -3;
          dVar10 = DAT_0002cdd0;
          dVar6 = DAT_0002cdd8;
        }
        else {
          iVar2 = 3;
          dVar10 = DAT_0002cd40;
          dVar6 = DAT_0002cd48;
        }
        goto LAB_0002cce8;
      }
    }
    else if (uVar4 != 0x401921fb) {
      if ((longlong)x < 0) {
        iVar2 = -4;
        dVar10 = DAT_0002cdb0;
        dVar6 = DAT_0002cdb8;
      }
      else {
        iVar2 = 4;
        dVar10 = DAT_0002cdc0;
        dVar6 = DAT_0002cdc8;
      }
LAB_0002cce8:
      dVar8 = (double)x + dVar10 + dVar6;
      (*y)[0] = (f64)dVar8;
      (*y)[1] = (f64)((((double)x + dVar10) - dVar8) + dVar6);
      return iVar2;
    }
    dVar6 = DAT_0002cd60 + (double)x * DAT_0002cd58 + DAT_0002cd68;
    dVar10 = (double)x + dVar6 * DAT_0002cd70;
    dVar8 = dVar6 * DAT_0002cd78;
    iVar3 = (int)(longlong)dVar6;
    if (DAT_0002cd80 <= dVar10 - dVar8) {
      if (DAT_0002cd88 < dVar10 - dVar8) {
        iVar3 = iVar3 + 1;
        dVar6 = dVar6 + 1.0;
        dVar10 = (double)x + dVar6 * DAT_0002cd70;
        dVar8 = dVar6 * DAT_0002cd78;
      }
    }
    else {
      iVar3 = iVar3 + -1;
      dVar6 = dVar6 + -1.0;
      dVar10 = (double)x + dVar6 * DAT_0002cd70;
      dVar8 = dVar6 * DAT_0002cd78;
                    /* Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 ui@[???] */
    }
    dVar7 = dVar10 - dVar8;
    (*y)[0] = (f64)dVar7;
    if (0x3f0fffff < ((uint)((ulonglong)dVar7 >> 0x20) & 0x7ff00000)) goto LAB_0002ccb4;
    dVar9 = dVar10 - dVar6 * DAT_0002cd90;
    dVar8 = dVar6 * DAT_0002cd98 - ((dVar10 - dVar9) - dVar6 * DAT_0002cd90);
    dVar7 = dVar9 - dVar8;
    (*y)[0] = (f64)dVar7;
    dVar10 = dVar9;
    if (0x3c < ((uint)((ulonglong)dVar7 >> 0x20) & 0x7fffffff) >> 0x18) goto LAB_0002ccb4;
  }
  dVar10 = dVar9 - dVar6 * DAT_0002cda0;
  dVar8 = dVar6 * DAT_0002cda8 - ((dVar9 - dVar10) - dVar6 * DAT_0002cda0);
  dVar7 = dVar10 - dVar8;
  (*y)[0] = (f64)dVar7;
LAB_0002ccb4:
  (*y)[1] = (f64)((dVar10 - dVar7) - dVar8);
  return iVar3;
}

