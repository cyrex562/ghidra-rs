
uint FUN_14000c380(undefined8 param_1,double *param_2)

{
  int iVar1;
  uint uVar2;
  double dVar3;
  uint uVar4;
  ulonglong uVar5;
  undefined1 in_XMM0 [16];
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  undefined1 local_40 [16];
  double local_30;
  double local_28;
  double local_20;
  
  dVar3 = in_XMM0._0_8_;
  uVar4 = in_XMM0._4_4_ & 0x7fffffff;
  if (uVar4 < 0x400f6a7b) {
    if ((in_XMM0._4_4_ & 0xfffff) != 0x921fb) {
      if (0x4002d97c < uVar4) {
        if ((longlong)dVar3 < 0) {
          dVar6 = dVar3 + 3.1415926534682512 + 1.2154201013012384e-10;
          *param_2 = dVar6;
          param_2[1] = ((dVar3 + 3.1415926534682512) - dVar6) + 1.2154201013012384e-10;
          return 0xfffffffe;
        }
        dVar6 = dVar3 + -3.1415926534682512 + -1.2154201013012384e-10;
        *param_2 = dVar6;
        param_2[1] = ((dVar3 + -3.1415926534682512) - dVar6) + -1.2154201013012384e-10;
        return 2;
      }
      if ((longlong)dVar3 < 0) {
        dVar6 = dVar3 + 1.5707963267341256 + 6.077100506506192e-11;
        *param_2 = dVar6;
        param_2[1] = ((dVar3 + 1.5707963267341256) - dVar6) + 6.077100506506192e-11;
        return 0xffffffff;
      }
      dVar6 = dVar3 + -1.5707963267341256 + -6.077100506506192e-11;
      *param_2 = dVar6;
      param_2[1] = ((dVar3 + -1.5707963267341256) - dVar6) + -6.077100506506192e-11;
      return 1;
    }
LAB_14000c470:
    dVar6 = dVar3 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    uVar2 = (uint)dVar6;
    dVar7 = dVar6 * -1.5707963267341256 + dVar3;
    dVar8 = dVar6 * 6.077100506506192e-11;
    if (-0.7853981633974483 <= dVar7 - dVar8) {
      if (0.7853981633974483 < dVar7 - dVar8) {
        uVar2 = uVar2 + 1;
        dVar6 = dVar6 + 1.0;
        goto LAB_14000c4e4;
      }
    }
    else {
      uVar2 = uVar2 - 1;
      dVar6 = dVar6 + -1.0;
LAB_14000c4e4:
      dVar7 = dVar3 + dVar6 * -1.5707963267341256;
      dVar8 = dVar6 * 6.077100506506192e-11;
    }
    dVar3 = dVar7 - dVar8;
    *param_2 = dVar3;
    if ((int)((uVar4 >> 0x14) - ((uint)((ulonglong)dVar3 >> 0x34) & 0x7ff)) < 0x11)
    goto LAB_14000c772;
    dVar9 = dVar7 - dVar6 * 6.077100506303966e-11;
    dVar8 = dVar6 * 2.0222662487959506e-21 - ((dVar7 - dVar9) - dVar6 * 6.077100506303966e-11);
    dVar3 = dVar9 - dVar8;
    *param_2 = dVar3;
    dVar7 = dVar9;
    if ((int)((uVar4 >> 0x14) - ((uint)((ulonglong)dVar3 >> 0x34) & 0x7ff)) < 0x32)
    goto LAB_14000c772;
  }
  else {
    if (0x401c463b < uVar4) {
      if (0x413921fa < uVar4) {
        if (0x7fefffff < uVar4) {
          *param_2 = dVar3 - dVar3;
          param_2[1] = dVar3 - dVar3;
          return 0;
        }
        dVar8 = (double)((ulonglong)dVar3 & 0xfffffffffffff | 0x4160000000000000);
        dVar6 = (double)(int)dVar8;
        dVar8 = (dVar8 - dVar6) * 16777216.0;
        dVar7 = (double)(int)dVar8;
        local_40._8_4_ = SUB84(dVar7,0);
        local_40._0_8_ = dVar6;
        local_40._12_4_ = (int)((ulonglong)dVar7 >> 0x20);
        local_30 = (dVar8 - dVar7) * 16777216.0;
        uVar5 = 4;
        do {
          iVar1 = (int)uVar5;
          uVar5 = (ulonglong)(iVar1 - 1);
        } while (*(double *)(local_40 + (ulonglong)(iVar1 - 2) * 8) == 0.0);
        uVar4 = FUN_140009da0((longlong)local_40,(undefined1 (*) [16])&local_28,
                              (ulonglong)((uVar4 >> 0x14) - 0x416),uVar5,1);
        if ((longlong)dVar3 < 0) {
          *param_2 = -local_28;
          param_2[1] = -local_20;
          return -uVar4;
        }
        *param_2 = local_28;
        param_2[1] = local_20;
        return uVar4;
      }
      goto LAB_14000c470;
    }
    if (uVar4 < 0x4015fdbd) {
      if (uVar4 != 0x4012d97c) {
        if ((longlong)dVar3 < 0) {
          dVar6 = dVar3 + 4.712388980202377 + 1.8231301519518578e-10;
          *param_2 = dVar6;
          param_2[1] = ((dVar3 + 4.712388980202377) - dVar6) + 1.8231301519518578e-10;
          return 0xfffffffd;
        }
        dVar6 = dVar3 + -4.712388980202377 + -1.8231301519518578e-10;
        *param_2 = dVar6;
        param_2[1] = ((dVar3 + -4.712388980202377) - dVar6) + -1.8231301519518578e-10;
        return 3;
      }
    }
    else if (uVar4 != 0x401921fb) {
      if ((longlong)dVar3 < 0) {
        dVar6 = dVar3 + 6.2831853069365025 + 2.430840202602477e-10;
        *param_2 = dVar6;
        param_2[1] = ((dVar3 + 6.2831853069365025) - dVar6) + 2.430840202602477e-10;
        return 0xfffffffc;
      }
      dVar6 = dVar3 + -6.2831853069365025 + -2.430840202602477e-10;
      *param_2 = dVar6;
      param_2[1] = ((dVar3 + -6.2831853069365025) - dVar6) + -2.430840202602477e-10;
      return 4;
    }
    dVar6 = dVar3 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    uVar2 = (uint)dVar6;
    dVar7 = dVar6 * -1.5707963267341256 + dVar3;
    dVar8 = dVar6 * 6.077100506506192e-11;
    if (-0.7853981633974483 <= dVar7 - dVar8) {
      if (0.7853981633974483 < dVar7 - dVar8) {
        uVar2 = uVar2 + 1;
        dVar6 = dVar6 + 1.0;
        goto LAB_14000c6de;
      }
    }
    else {
      uVar2 = uVar2 - 1;
      dVar6 = dVar6 + -1.0;
LAB_14000c6de:
      dVar7 = dVar3 + dVar6 * -1.5707963267341256;
      dVar8 = dVar6 * 6.077100506506192e-11;
    }
    dVar3 = dVar7 - dVar8;
    *param_2 = dVar3;
    if (0x3f0 < ((uint)((ulonglong)dVar3 >> 0x34) & 0x7ff)) goto LAB_14000c772;
    dVar9 = dVar7 - dVar6 * 6.077100506303966e-11;
    dVar8 = dVar6 * 2.0222662487959506e-21 - ((dVar7 - dVar9) - dVar6 * 6.077100506303966e-11);
    dVar3 = dVar9 - dVar8;
    *param_2 = dVar3;
    dVar7 = dVar9;
    if (0x3c < ((byte)((ulonglong)dVar3 >> 0x38) & 0x7f)) goto LAB_14000c772;
  }
  dVar7 = dVar9 - dVar6 * 2.0222662487111665e-21;
  dVar8 = dVar6 * 8.4784276603689e-32 - ((dVar9 - dVar7) - dVar6 * 2.0222662487111665e-21);
  dVar3 = dVar7 - dVar8;
  *param_2 = dVar3;
LAB_14000c772:
  param_2[1] = (dVar7 - dVar3) - dVar8;
  return uVar2;
}

