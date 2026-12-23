
i32 rem_pio2(f64 x,f64 (*y) [2])

{
  i32 iVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  double *pdVar5;
  double dVar6;
  f64 fVar7;
  double in_f1;
  double dVar8;
  double dVar9;
  double dVar10;
  double dVar11;
  uint local_c8;
  uint local_c0;
  uint local_b0;
  uint local_a8;
  uint local_98;
  uint local_90;
  uint local_80;
  uint local_78;
  uint local_40;
  double local_38;
  double local_30;
  double local_28 [5];
  
                    /* Unresolved local var: f64[3] tx@[???]
                       Unresolved local var: f64[2] ty@[???]
                       Unresolved local var: u64 ui@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 i@[???] */
  local_40 = (uint)((ulonglong)in_f1 >> 0x20);
  uVar2 = local_40 & 0x7fffffff;
  if (uVar2 < 0x400f6a7b) {
    if ((local_40 & 0xfffff) != 0x921fb) {
      if (uVar2 < 0x4002d97d) {
        if ((longlong)in_f1 < 0) {
          dVar10 = 1.5707963267341256;
          dVar6 = 6.077100506506192e-11;
          iVar3 = -1;
        }
        else {
          dVar10 = -1.5707963267341256;
          dVar6 = -6.077100506506192e-11;
          iVar3 = 1;
        }
      }
      else if ((longlong)in_f1 < 0) {
        dVar10 = 3.1415926534682512;
        dVar6 = 1.2154201013012384e-10;
        iVar3 = -2;
      }
      else {
        dVar10 = -3.1415926534682512;
        dVar6 = -1.2154201013012384e-10;
        iVar3 = 2;
      }
      goto LAB_0004b070;
    }
                    /* Unresolved local var: f64 fn@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 ui@[???] */
    dVar6 = in_f1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    iVar3 = (int)dVar6;
    dVar10 = dVar6 * 6.077100506506192e-11;
    dVar9 = in_f1 + dVar6 * -1.5707963267341256;
    if (-0.7853981633974483 <= dVar9 - dVar10) {
      if (0.7853981633974483 < dVar9 - dVar10) {
        dVar6 = dVar6 + 1.0;
        iVar3 = iVar3 + 1;
        dVar9 = in_f1 + dVar6 * -1.5707963267341256;
        dVar10 = dVar6 * 6.077100506506192e-11;
      }
    }
    else {
      iVar3 = iVar3 + -1;
      dVar6 = dVar6 + -1.0;
      dVar9 = in_f1 + dVar6 * -1.5707963267341256;
      dVar10 = dVar6 * 6.077100506506192e-11;
    }
    dVar8 = dVar9 - dVar10;
    (*y)[0] = (f64)dVar8;
    uVar2 = local_40 >> 0x14 & 0x7ff;
    if (0x10 < (int)(uVar2 - ((uint)((ulonglong)dVar8 >> 0x34) & 0x7ff))) {
      dVar11 = dVar9 - dVar6 * 6.077100506303966e-11;
      dVar10 = dVar6 * 2.0222662487959506e-21 - ((dVar9 - dVar11) - dVar6 * 6.077100506303966e-11);
      dVar8 = dVar11 - dVar10;
      (*y)[0] = (f64)dVar8;
      iVar4 = uVar2 - ((uint)((ulonglong)dVar8 >> 0x34) & 0x7ff);
joined_r0x0004adbc:
      dVar9 = dVar11;
      if (0x31 < iVar4) {
LAB_0004abfc:
        dVar9 = dVar11 - dVar6 * 2.0222662487111665e-21;
        dVar10 = dVar6 * 8.4784276603689e-32 - ((dVar11 - dVar9) - dVar6 * 2.0222662487111665e-21);
        dVar8 = dVar9 - dVar10;
        (*y)[0] = (f64)dVar8;
      }
    }
  }
  else if (uVar2 < 0x401c463c) {
    if (uVar2 < 0x4015fdbd) {
      if (uVar2 != 0x4012d97c) {
        if ((longlong)in_f1 < 0) {
          dVar10 = 4.712388980202377;
          dVar6 = 1.8231301519518578e-10;
          iVar3 = -3;
        }
        else {
          dVar10 = -4.712388980202377;
          dVar6 = -1.8231301519518578e-10;
          iVar3 = 3;
        }
        goto LAB_0004b070;
      }
                    /* Unresolved local var: f64 fn@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 ui@[???] */
      dVar6 = in_f1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      iVar3 = (int)dVar6;
      dVar10 = dVar6 * 6.077100506506192e-11;
      dVar9 = in_f1 + dVar6 * -1.5707963267341256;
      if (-0.7853981633974483 <= dVar9 - dVar10) {
        if (0.7853981633974483 < dVar9 - dVar10) {
          dVar6 = dVar6 + 1.0;
          iVar3 = iVar3 + 1;
          dVar9 = in_f1 + dVar6 * -1.5707963267341256;
          dVar10 = dVar6 * 6.077100506506192e-11;
        }
      }
      else {
        iVar3 = iVar3 + -1;
        dVar6 = dVar6 + -1.0;
        dVar9 = in_f1 + dVar6 * -1.5707963267341256;
        dVar10 = dVar6 * 6.077100506506192e-11;
      }
      dVar8 = dVar9 - dVar10;
      (*y)[0] = (f64)dVar8;
      if (((uint)((ulonglong)dVar8 >> 0x34) & 0x7ff) < 0x3f1) {
        dVar11 = dVar9 - dVar6 * 6.077100506303966e-11;
        dVar10 = dVar6 * 2.0222662487959506e-21 - ((dVar9 - dVar11) - dVar6 * 6.077100506303966e-11)
        ;
        dVar8 = dVar11 - dVar10;
        (*y)[0] = (f64)dVar8;
        dVar9 = dVar11;
        if (((uint)((ulonglong)dVar8 >> 0x38) & 0x7f) < 0x3d) goto LAB_0004abfc;
      }
    }
    else {
      if (uVar2 != 0x401921fb) {
        if ((longlong)in_f1 < 0) {
          dVar10 = 6.2831853069365025;
          dVar6 = 2.430840202602477e-10;
          iVar3 = -4;
        }
        else {
          dVar10 = -6.2831853069365025;
          dVar6 = -2.430840202602477e-10;
          iVar3 = 4;
        }
LAB_0004b070:
        dVar9 = in_f1 + dVar10 + dVar6;
        fVar7 = (f64)(((in_f1 + dVar10) - dVar9) + dVar6);
        (*y)[0] = (f64)dVar9;
        goto LAB_0004b084;
      }
                    /* Unresolved local var: f64 fn@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 ui@[???] */
      dVar6 = in_f1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      iVar3 = (int)dVar6;
      dVar10 = dVar6 * 6.077100506506192e-11;
      dVar9 = in_f1 + dVar6 * -1.5707963267341256;
      if (-0.7853981633974483 <= dVar9 - dVar10) {
        if (0.7853981633974483 < dVar9 - dVar10) {
          dVar6 = dVar6 + 1.0;
          iVar3 = iVar3 + 1;
          dVar9 = in_f1 + dVar6 * -1.5707963267341256;
          dVar10 = dVar6 * 6.077100506506192e-11;
        }
      }
      else {
        iVar3 = iVar3 + -1;
        dVar6 = dVar6 + -1.0;
        dVar9 = in_f1 + dVar6 * -1.5707963267341256;
        dVar10 = dVar6 * 6.077100506506192e-11;
      }
      dVar8 = dVar9 - dVar10;
      (*y)[0] = (f64)dVar8;
      if (((uint)((ulonglong)dVar8 >> 0x34) & 0x7ff) < 0x3f1) {
        dVar11 = dVar9 - dVar6 * 6.077100506303966e-11;
        dVar10 = dVar6 * 2.0222662487959506e-21 - ((dVar9 - dVar11) - dVar6 * 6.077100506303966e-11)
        ;
        dVar8 = dVar11 - dVar10;
        (*y)[0] = (f64)dVar8;
        dVar9 = dVar11;
        if (((uint)((ulonglong)dVar8 >> 0x38) & 0x7f) < 0x3d) goto LAB_0004abfc;
      }
    }
  }
  else {
    if (0x413921fa < uVar2) {
      uVar2 = local_40 >> 0x14 & 0x7ff;
      if (uVar2 < 0x7ff) {
        dVar10 = (double)((ulonglong)in_f1 & 0xfffffffffffff | 0x4160000000000000);
        local_38 = (double)CONCAT44(0x43300000,(int)dVar10 ^ 0x80000000) - 4503601774854144.0;
        dVar10 = (dVar10 - local_38) * 16777216.0;
        pdVar5 = local_28 + 1;
        local_30 = (double)CONCAT44(0x43300000,(int)dVar10 ^ 0x80000000) - 4503601774854144.0;
        local_28[0] = (dVar10 - local_30) * 16777216.0;
        do {
          pdVar5 = pdVar5 + -1;
        } while (*pdVar5 == 0.0);
        iVar1 = rem_pio2_large((i32)&local_38,(i32)(local_28 + 1),uVar2 - 0x416);
        if ((longlong)in_f1 < 0) {
          (*y)[0] = (f64)-local_28[1];
          (*y)[1] = (f64)-local_28[2];
          return -iVar1;
        }
        (*y)[0] = (f64)local_28[1];
        (*y)[1] = (f64)local_28[2];
        return iVar1;
      }
      fVar7 = (f64)(in_f1 - in_f1);
      (*y)[0] = fVar7;
      iVar3 = 0;
      goto LAB_0004b084;
    }
                    /* Unresolved local var: f64 fn@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 ui@[???] */
    dVar6 = in_f1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    iVar3 = (int)dVar6;
    dVar10 = dVar6 * 6.077100506506192e-11;
    dVar9 = in_f1 + dVar6 * -1.5707963267341256;
    if (-0.7853981633974483 <= dVar9 - dVar10) {
      if (0.7853981633974483 < dVar9 - dVar10) {
        dVar6 = dVar6 + 1.0;
        iVar3 = iVar3 + 1;
        dVar9 = in_f1 + dVar6 * -1.5707963267341256;
        dVar10 = dVar6 * 6.077100506506192e-11;
      }
    }
    else {
      iVar3 = iVar3 + -1;
      dVar6 = dVar6 + -1.0;
      dVar9 = in_f1 + dVar6 * -1.5707963267341256;
      dVar10 = dVar6 * 6.077100506506192e-11;
    }
    dVar8 = dVar9 - dVar10;
    (*y)[0] = (f64)dVar8;
    uVar2 = local_40 >> 0x14 & 0x7ff;
    if (0x10 < (int)(uVar2 - ((uint)((ulonglong)dVar8 >> 0x34) & 0x7ff))) {
      dVar11 = dVar9 - dVar6 * 6.077100506303966e-11;
      dVar10 = dVar6 * 2.0222662487959506e-21 - ((dVar9 - dVar11) - dVar6 * 6.077100506303966e-11);
      dVar8 = dVar11 - dVar10;
      (*y)[0] = (f64)dVar8;
      iVar4 = uVar2 - ((uint)((ulonglong)dVar8 >> 0x34) & 0x7ff);
      goto joined_r0x0004adbc;
    }
  }
  fVar7 = (f64)((dVar9 - dVar8) - dVar10);
LAB_0004b084:
  (*y)[1] = fVar7;
  return iVar3;
}

