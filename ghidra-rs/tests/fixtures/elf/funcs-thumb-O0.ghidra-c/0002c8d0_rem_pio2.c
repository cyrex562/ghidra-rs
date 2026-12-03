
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
          dVar6 = 1.5707963267341256;
          iVar2 = -1;
          dVar7 = 6.077100506506192e-11;
        }
        else {
          dVar6 = -1.5707963267341256;
          iVar2 = 1;
          dVar7 = -6.077100506506192e-11;
        }
      }
      else if ((longlong)x < 0) {
        dVar6 = 3.1415926534682512;
        iVar2 = -2;
        dVar7 = 1.2154201013012384e-10;
      }
      else {
        dVar6 = -3.1415926534682512;
        iVar2 = 2;
        dVar7 = -1.2154201013012384e-10;
      }
      goto LAB_0002cce8;
    }
LAB_0002c98c:
    dVar7 = (double)x * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    dVar6 = (double)x + dVar7 * -1.5707963267341256;
    dVar9 = dVar7 * 6.077100506506192e-11;
    iVar3 = (int)(longlong)dVar7;
    if (-0.7853981633974483 <= dVar6 - dVar9) {
      if (0.7853981633974483 < dVar6 - dVar9) {
        iVar3 = iVar3 + 1;
        dVar7 = dVar7 + 1.0;
        dVar6 = (double)x + dVar7 * -1.5707963267341256;
        dVar9 = dVar7 * 6.077100506506192e-11;
      }
    }
    else {
      iVar3 = iVar3 + -1;
      dVar7 = dVar7 + -1.0;
      dVar6 = (double)x + dVar7 * -1.5707963267341256;
      dVar9 = dVar7 * 6.077100506506192e-11;
                    /* Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 ui@[???] */
    }
    dVar8 = dVar6 - dVar9;
    (*y)[0] = (f64)dVar8;
    if ((int)((uVar4 >> 0x14) - (((uint)((ulonglong)dVar8 >> 0x20) & 0x7fffffff) >> 0x14)) < 0x11)
    goto LAB_0002ccb4;
    dVar10 = dVar6 - dVar7 * 6.077100506303966e-11;
    dVar9 = dVar7 * 2.0222662487959506e-21 - ((dVar6 - dVar10) - dVar7 * 6.077100506303966e-11);
    dVar8 = dVar10 - dVar9;
    (*y)[0] = (f64)dVar8;
    dVar6 = dVar10;
    if ((int)((uVar4 >> 0x14) - (((uint)((ulonglong)dVar8 >> 0x20) & 0x7fffffff) >> 0x14)) < 0x32)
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
        dVar6 = (double)(((ulonglong)(uVar5 & 0xfffff | 0x41600000) << 0x20) +
                        ((ulonglong)x & 0xffffffff));
        local_38 = (double)VectorSignedToFloat((int)(longlong)dVar6,(byte)(in_fpscr >> 0x16) & 3);
        dVar6 = (dVar6 - local_38) * 16777216.0;
        local_30 = (double)VectorSignedToFloat((int)(longlong)dVar6,(byte)(in_fpscr >> 0x16) & 3);
        local_28[0] = (dVar6 - local_30) * 16777216.0;
        do {
          dVar6 = *pdVar1;
          pdVar1 = pdVar1 + -1;
        } while (dVar6 == 0.0);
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
          dVar6 = 4.712388980202377;
          iVar2 = -3;
          dVar7 = 1.8231301519518578e-10;
        }
        else {
          dVar6 = -4.712388980202377;
          iVar2 = 3;
          dVar7 = -1.8231301519518578e-10;
        }
        goto LAB_0002cce8;
      }
    }
    else if (uVar4 != 0x401921fb) {
      if ((longlong)x < 0) {
        dVar6 = 6.2831853069365025;
        iVar2 = -4;
        dVar7 = 2.430840202602477e-10;
      }
      else {
        dVar6 = -6.2831853069365025;
        iVar2 = 4;
        dVar7 = -2.430840202602477e-10;
      }
LAB_0002cce8:
      dVar9 = (double)x + dVar6 + dVar7;
      (*y)[0] = (f64)dVar9;
      (*y)[1] = (f64)((((double)x + dVar6) - dVar9) + dVar7);
      return iVar2;
    }
    dVar7 = (double)x * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    dVar6 = (double)x + dVar7 * -1.5707963267341256;
    dVar9 = dVar7 * 6.077100506506192e-11;
    iVar3 = (int)(longlong)dVar7;
    if (-0.7853981633974483 <= dVar6 - dVar9) {
      if (0.7853981633974483 < dVar6 - dVar9) {
        iVar3 = iVar3 + 1;
        dVar7 = dVar7 + 1.0;
        dVar6 = (double)x + dVar7 * -1.5707963267341256;
        dVar9 = dVar7 * 6.077100506506192e-11;
      }
    }
    else {
      iVar3 = iVar3 + -1;
      dVar7 = dVar7 + -1.0;
      dVar6 = (double)x + dVar7 * -1.5707963267341256;
      dVar9 = dVar7 * 6.077100506506192e-11;
                    /* Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 ui@[???] */
    }
    dVar8 = dVar6 - dVar9;
    (*y)[0] = (f64)dVar8;
    if (0x3f0fffff < ((uint)((ulonglong)dVar8 >> 0x20) & 0x7ff00000)) goto LAB_0002ccb4;
    dVar10 = dVar6 - dVar7 * 6.077100506303966e-11;
    dVar9 = dVar7 * 2.0222662487959506e-21 - ((dVar6 - dVar10) - dVar7 * 6.077100506303966e-11);
    dVar8 = dVar10 - dVar9;
    (*y)[0] = (f64)dVar8;
    dVar6 = dVar10;
    if (0x3c < ((uint)((ulonglong)dVar8 >> 0x20) & 0x7fffffff) >> 0x18) goto LAB_0002ccb4;
  }
  dVar6 = dVar10 - dVar7 * 2.0222662487111665e-21;
  dVar9 = dVar7 * 8.4784276603689e-32 - ((dVar10 - dVar6) - dVar7 * 2.0222662487111665e-21);
  dVar8 = dVar6 - dVar9;
  (*y)[0] = (f64)dVar8;
LAB_0002ccb4:
  (*y)[1] = (f64)((dVar6 - dVar8) - dVar9);
  return iVar3;
}

