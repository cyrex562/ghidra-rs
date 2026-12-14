
i32 rem_pio2(f64 x,f64 (*y) [2])

{
  uint uVar1;
  double *in_a0;
  double *pdVar2;
  double in_f0_1;
  uint uVar4;
  double dVar3;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  int iVar9;
  double local_38;
  double local_30;
  double local_28 [3];
  
                    /* Unresolved local var: f64[3] tx@[DW_OP_breg29(sp): 0]
                       Unresolved local var: f64[2] ty@[DW_OP_breg29(sp): +24]
                       Unresolved local var: u64 ui@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 i@[???] */
  uVar4 = (uint)((ulonglong)in_f0_1 >> 0x20);
  uVar1 = uVar4 & 0x7fffffff;
  if (uVar1 < 0x400f6a7b) {
    if ((uVar4 & 0xfffff) == 0x921fb) {
                    /* Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 ui@[???] */
      dVar5 = in_f0_1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      dVar6 = dVar5 * -1.5707963267341256 + in_f0_1;
      dVar7 = dVar5 * 6.077100506506192e-11;
      iVar9 = (int)dVar5;
      if (dVar6 - dVar7 < -0.7853981633974483) {
        iVar9 = iVar9 + -1;
        dVar5 = dVar5 + -1.0;
        dVar6 = dVar5 * -1.5707963267341256 + in_f0_1;
        dVar7 = dVar5 * 6.077100506506192e-11;
      }
      else if (0.7853981633974483 < dVar6 - dVar7) {
        iVar9 = iVar9 + 1;
        dVar5 = dVar5 + 1.0;
        dVar6 = dVar5 * -1.5707963267341256 + in_f0_1;
        dVar7 = dVar5 * 6.077100506506192e-11;
      }
      dVar3 = dVar6 - dVar7;
      *in_a0 = dVar3;
      dVar8 = dVar6;
      if (0x10 < (int)((uVar1 >> 0x14) - (((uint)((ulonglong)dVar3 >> 0x20) & 0x7fffffff) >> 0x14)))
      {
        dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
        dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
        dVar3 = dVar8 - dVar7;
        *in_a0 = dVar3;
        if (0x31 < (int)((uVar1 >> 0x14) - (((uint)((ulonglong)dVar3 >> 0x20) & 0x7fffffff) >> 0x14)
                        )) {
          dVar6 = dVar8 - dVar5 * 2.0222662487111665e-21;
          dVar7 = dVar5 * 8.4784276603689e-32 - ((dVar8 - dVar6) - dVar5 * 2.0222662487111665e-21);
          dVar3 = dVar6 - dVar7;
          *in_a0 = dVar3;
          dVar8 = dVar6;
        }
      }
      in_a0[1] = (dVar8 - dVar3) - dVar7;
    }
    else if (uVar1 < 0x4002d97d) {
      if ((longlong)in_f0_1 < 0) {
        iVar9 = -1;
        dVar5 = in_f0_1 + 1.5707963267341256 + 6.077100506506192e-11;
        *in_a0 = dVar5;
        in_a0[1] = ((in_f0_1 + 1.5707963267341256) - dVar5) + 6.077100506506192e-11;
      }
      else {
        iVar9 = 1;
        dVar5 = in_f0_1 + -1.5707963267341256 + -6.077100506506192e-11;
        *in_a0 = dVar5;
        in_a0[1] = ((in_f0_1 + -1.5707963267341256) - dVar5) + -6.077100506506192e-11;
      }
    }
    else if ((longlong)in_f0_1 < 0) {
      iVar9 = -2;
      dVar5 = in_f0_1 + 3.1415926534682512 + 1.2154201013012384e-10;
      *in_a0 = dVar5;
      in_a0[1] = ((in_f0_1 + 3.1415926534682512) - dVar5) + 1.2154201013012384e-10;
    }
    else {
      iVar9 = 2;
      dVar5 = in_f0_1 + -3.1415926534682512 + -1.2154201013012384e-10;
      *in_a0 = dVar5;
      in_a0[1] = ((in_f0_1 + -3.1415926534682512) - dVar5) + -1.2154201013012384e-10;
    }
  }
  else if (uVar1 < 0x401c463c) {
    if (uVar1 < 0x4015fdbd) {
      if (uVar1 == 0x4012d97c) {
                    /* Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 ui@[???] */
        dVar5 = in_f0_1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
        dVar6 = dVar5 * -1.5707963267341256 + in_f0_1;
        dVar7 = dVar5 * 6.077100506506192e-11;
        iVar9 = (int)dVar5;
        if (dVar6 - dVar7 < -0.7853981633974483) {
          iVar9 = iVar9 + -1;
          dVar5 = dVar5 + -1.0;
          dVar6 = dVar5 * -1.5707963267341256 + in_f0_1;
          dVar7 = dVar5 * 6.077100506506192e-11;
        }
        else if (0.7853981633974483 < dVar6 - dVar7) {
          iVar9 = iVar9 + 1;
          dVar5 = dVar5 + 1.0;
          dVar6 = dVar5 * -1.5707963267341256 + in_f0_1;
          dVar7 = dVar5 * 6.077100506506192e-11;
        }
        dVar3 = dVar6 - dVar7;
        *in_a0 = dVar3;
        dVar8 = dVar6;
        if (((uint)((ulonglong)dVar3 >> 0x20) & 0x7ff00000) >> 0x14 < 0x3f1) {
          dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
          dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11)
          ;
          dVar3 = dVar8 - dVar7;
          *in_a0 = dVar3;
          if (((uint)((ulonglong)dVar3 >> 0x20) & 0x7f000000) >> 0x18 < 0x3d) {
            dVar6 = dVar8 - dVar5 * 2.0222662487111665e-21;
            dVar7 = dVar5 * 8.4784276603689e-32 - ((dVar8 - dVar6) - dVar5 * 2.0222662487111665e-21)
            ;
            dVar3 = dVar6 - dVar7;
            *in_a0 = dVar3;
            dVar8 = dVar6;
          }
        }
        in_a0[1] = (dVar8 - dVar3) - dVar7;
      }
      else if ((longlong)in_f0_1 < 0) {
        iVar9 = -3;
        dVar5 = in_f0_1 + 4.712388980202377 + 1.8231301519518578e-10;
        *in_a0 = dVar5;
        in_a0[1] = ((in_f0_1 + 4.712388980202377) - dVar5) + 1.8231301519518578e-10;
      }
      else {
        iVar9 = 3;
        dVar5 = in_f0_1 + -4.712388980202377 + -1.8231301519518578e-10;
        *in_a0 = dVar5;
        in_a0[1] = ((in_f0_1 + -4.712388980202377) - dVar5) + -1.8231301519518578e-10;
      }
    }
    else if (uVar1 == 0x401921fb) {
                    /* Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 ui@[???] */
      dVar5 = in_f0_1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      dVar6 = dVar5 * -1.5707963267341256 + in_f0_1;
      dVar7 = dVar5 * 6.077100506506192e-11;
      iVar9 = (int)dVar5;
      if (dVar6 - dVar7 < -0.7853981633974483) {
        iVar9 = iVar9 + -1;
        dVar5 = dVar5 + -1.0;
        dVar6 = dVar5 * -1.5707963267341256 + in_f0_1;
        dVar7 = dVar5 * 6.077100506506192e-11;
      }
      else if (0.7853981633974483 < dVar6 - dVar7) {
        iVar9 = iVar9 + 1;
        dVar5 = dVar5 + 1.0;
        dVar6 = dVar5 * -1.5707963267341256 + in_f0_1;
        dVar7 = dVar5 * 6.077100506506192e-11;
      }
      dVar3 = dVar6 - dVar7;
      *in_a0 = dVar3;
      dVar8 = dVar6;
      if (((uint)((ulonglong)dVar3 >> 0x20) & 0x7ff00000) >> 0x14 < 0x3f1) {
        dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
        dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
        dVar3 = dVar8 - dVar7;
        *in_a0 = dVar3;
        if (((uint)((ulonglong)dVar3 >> 0x20) & 0x7f000000) >> 0x18 < 0x3d) {
          dVar6 = dVar8 - dVar5 * 2.0222662487111665e-21;
          dVar7 = dVar5 * 8.4784276603689e-32 - ((dVar8 - dVar6) - dVar5 * 2.0222662487111665e-21);
          dVar3 = dVar6 - dVar7;
          *in_a0 = dVar3;
          dVar8 = dVar6;
        }
      }
      in_a0[1] = (dVar8 - dVar3) - dVar7;
    }
    else if ((longlong)in_f0_1 < 0) {
      iVar9 = -4;
      dVar5 = in_f0_1 + 6.2831853069365025 + 2.430840202602477e-10;
      *in_a0 = dVar5;
      in_a0[1] = ((in_f0_1 + 6.2831853069365025) - dVar5) + 2.430840202602477e-10;
    }
    else {
      iVar9 = 4;
      dVar5 = in_f0_1 + -6.2831853069365025 + -2.430840202602477e-10;
      *in_a0 = dVar5;
      in_a0[1] = ((in_f0_1 + -6.2831853069365025) - dVar5) + -2.430840202602477e-10;
    }
  }
  else if (uVar1 < 0x413921fb) {
                    /* Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 fn@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 ui@[???] */
    dVar5 = in_f0_1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    dVar6 = dVar5 * -1.5707963267341256 + in_f0_1;
    dVar7 = dVar5 * 6.077100506506192e-11;
    iVar9 = (int)dVar5;
    if (dVar6 - dVar7 < -0.7853981633974483) {
      iVar9 = iVar9 + -1;
      dVar5 = dVar5 + -1.0;
      dVar6 = dVar5 * -1.5707963267341256 + in_f0_1;
      dVar7 = dVar5 * 6.077100506506192e-11;
    }
    else if (0.7853981633974483 < dVar6 - dVar7) {
      iVar9 = iVar9 + 1;
      dVar5 = dVar5 + 1.0;
      dVar6 = dVar5 * -1.5707963267341256 + in_f0_1;
      dVar7 = dVar5 * 6.077100506506192e-11;
    }
    dVar3 = dVar6 - dVar7;
    *in_a0 = dVar3;
    dVar8 = dVar6;
    if (0x10 < (int)((uVar1 >> 0x14) - (((uint)((ulonglong)dVar3 >> 0x20) & 0x7fffffff) >> 0x14))) {
      dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
      dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
      dVar3 = dVar8 - dVar7;
      *in_a0 = dVar3;
      if (0x31 < (int)((uVar1 >> 0x14) - (((uint)((ulonglong)dVar3 >> 0x20) & 0x7fffffff) >> 0x14)))
      {
        dVar6 = dVar8 - dVar5 * 2.0222662487111665e-21;
        dVar7 = dVar5 * 8.4784276603689e-32 - ((dVar8 - dVar6) - dVar5 * 2.0222662487111665e-21);
        dVar3 = dVar6 - dVar7;
        *in_a0 = dVar3;
        dVar8 = dVar6;
      }
    }
    in_a0[1] = (dVar8 - dVar3) - dVar7;
  }
  else if (uVar1 >> 0x14 < 0x7ff) {
    dVar5 = (double)((ulonglong)in_f0_1 & 0xfffffffffffff | 0x4160000000000000);
    pdVar2 = local_28;
    local_38 = (double)(int)dVar5;
    dVar5 = dVar5 - local_38;
    local_30 = (double)(int)(dVar5 * 16777216.0);
    local_28[0] = (dVar5 * 16777216.0 - local_30) * 16777216.0;
    do {
      dVar5 = *pdVar2;
      pdVar2 = pdVar2 + -1;
    } while (dVar5 == 0.0);
    iVar9 = rem_pio2_large((i32)&local_38,(i32)(local_28 + 1),(uVar1 >> 0x14) - 0x416);
    if ((longlong)in_f0_1 < 0) {
      iVar9 = -iVar9;
      *in_a0 = -local_28[1];
      in_a0[1] = -local_28[2];
    }
    else {
      *in_a0 = local_28[1];
      in_a0[1] = local_28[2];
    }
  }
  else {
    iVar9 = 0;
    in_a0[1] = in_f0_1 - in_f0_1;
    *in_a0 = in_f0_1 - in_f0_1;
  }
  return iVar9;
}

