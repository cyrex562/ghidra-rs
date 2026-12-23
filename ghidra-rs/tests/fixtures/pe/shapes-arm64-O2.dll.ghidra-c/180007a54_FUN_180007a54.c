
uint FUN_180007a54(double param_1,double *param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double local_48 [4];
  double local_28;
  
  uVar2 = (uint)((ulonglong)param_1 >> 0x20);
  uVar3 = uVar2 & 0x7fffffff;
  if (uVar3 < 0x400f6a7b) {
    if ((uVar2 & 0xfffff) != 0x921fb) {
      if (0x4002d97c < uVar3) {
        if ((longlong)param_1 < 0) {
          dVar5 = param_1 + 3.1415926534682512 + 1.2154201013012384e-10;
          *param_2 = dVar5;
          param_2[1] = ((param_1 + 3.1415926534682512) - dVar5) + 1.2154201013012384e-10;
          return 0xfffffffe;
        }
        dVar5 = param_1 + -3.1415926534682512 + -1.2154201013012384e-10;
        *param_2 = dVar5;
        param_2[1] = ((param_1 + -3.1415926534682512) - dVar5) + -1.2154201013012384e-10;
        return 2;
      }
      if ((longlong)param_1 < 0) {
        dVar5 = param_1 + 1.5707963267341256 + 6.077100506506192e-11;
        *param_2 = dVar5;
        param_2[1] = ((param_1 + 1.5707963267341256) - dVar5) + 6.077100506506192e-11;
        return 0xffffffff;
      }
      dVar5 = param_1 + -1.5707963267341256 + -6.077100506506192e-11;
      *param_2 = dVar5;
      param_2[1] = ((param_1 + -1.5707963267341256) - dVar5) + -6.077100506506192e-11;
      return 1;
    }
LAB_180007b74:
    dVar5 = param_1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    dVar7 = dVar5 * 6.077100506506192e-11;
    uVar2 = (uint)dVar5;
    dVar6 = param_1 + dVar5 * -1.5707963267341256;
    if (-0.7853981633974483 <= dVar6 - dVar7) {
      if (0.7853981633974483 < dVar6 - dVar7) {
        dVar6 = 1.0;
        uVar2 = uVar2 + 1;
        goto LAB_180007bf0;
      }
    }
    else {
      dVar6 = -1.0;
      uVar2 = uVar2 - 1;
LAB_180007bf0:
      dVar5 = dVar5 + dVar6;
      dVar7 = dVar5 * 6.077100506506192e-11;
      dVar6 = param_1 + dVar5 * -1.5707963267341256;
    }
    dVar4 = dVar6 - dVar7;
    *param_2 = dVar4;
    if ((int)((uVar3 >> 0x14) - ((uint)((ulonglong)dVar4 >> 0x34) & 0x7ff)) < 0x11)
    goto LAB_180007f60;
    dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
    dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
    dVar4 = dVar8 - dVar7;
    *param_2 = dVar4;
    dVar6 = dVar8;
    if ((int)((uVar3 >> 0x14) - ((uint)((ulonglong)dVar4 >> 0x34) & 0x7ff)) < 0x32)
    goto LAB_180007f60;
  }
  else {
    if (0x401c463b < uVar3) {
      if (0x413921fa < uVar3) {
        if (0x7fe < uVar3 >> 0x14) {
          *param_2 = param_1 - param_1;
          param_2[1] = param_1 - param_1;
          return 0;
        }
        dVar5 = (double)((ulonglong)param_1 & 0xfffffffffffff | 0x4160000000000000);
        uVar2 = 4;
        local_48[0] = (double)(int)dVar5;
        dVar5 = dVar5 - local_48[0];
        local_48[1] = (double)(int)(dVar5 * 16777216.0);
        local_48[2] = (dVar5 * 16777216.0 - local_48[1]) * 16777216.0;
        do {
          uVar1 = uVar2 - 2;
          uVar2 = uVar2 - 1;
        } while (local_48[uVar1] == 0.0);
        uVar2 = FUN_180008130(local_48,local_48 + 3,(uVar3 >> 0x14) - 0x416,uVar2,1);
        if ((longlong)param_1 < 0) {
          *param_2 = -local_48[3];
          param_2[1] = -local_28;
          return -uVar2;
        }
        *param_2 = local_48[3];
        param_2[1] = local_28;
        return uVar2;
      }
      goto LAB_180007b74;
    }
    if (uVar3 < 0x4015fdbd) {
      if (uVar3 != 0x4012d97c) {
        if ((longlong)param_1 < 0) {
          dVar5 = param_1 + 4.712388980202377 + 1.8231301519518578e-10;
          *param_2 = dVar5;
          param_2[1] = ((param_1 + 4.712388980202377) - dVar5) + 1.8231301519518578e-10;
          return 0xfffffffd;
        }
        dVar5 = param_1 + -4.712388980202377 + -1.8231301519518578e-10;
        *param_2 = dVar5;
        param_2[1] = ((param_1 + -4.712388980202377) - dVar5) + -1.8231301519518578e-10;
        return 3;
      }
      dVar5 = param_1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      dVar7 = dVar5 * 6.077100506506192e-11;
      uVar2 = (uint)dVar5;
      dVar6 = param_1 + dVar5 * -1.5707963267341256;
      if (-0.7853981633974483 <= dVar6 - dVar7) {
        if (0.7853981633974483 < dVar6 - dVar7) {
          dVar6 = 1.0;
          uVar2 = uVar2 + 1;
          goto LAB_180007eb0;
        }
      }
      else {
        dVar6 = -1.0;
        uVar2 = uVar2 - 1;
LAB_180007eb0:
        dVar5 = dVar5 + dVar6;
        dVar7 = dVar5 * 6.077100506506192e-11;
        dVar6 = param_1 + dVar5 * -1.5707963267341256;
      }
      dVar4 = dVar6 - dVar7;
      *param_2 = dVar4;
    }
    else {
      if (uVar3 != 0x401921fb) {
        if ((longlong)param_1 < 0) {
          dVar5 = param_1 + 6.2831853069365025 + 2.430840202602477e-10;
          *param_2 = dVar5;
          param_2[1] = ((param_1 + 6.2831853069365025) - dVar5) + 2.430840202602477e-10;
          return 0xfffffffc;
        }
        dVar5 = param_1 + -6.2831853069365025 + -2.430840202602477e-10;
        *param_2 = dVar5;
        param_2[1] = ((param_1 + -6.2831853069365025) - dVar5) + -2.430840202602477e-10;
        return 4;
      }
      dVar5 = param_1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      dVar7 = dVar5 * 6.077100506506192e-11;
      uVar2 = (uint)dVar5;
      dVar6 = param_1 + dVar5 * -1.5707963267341256;
      if (-0.7853981633974483 <= dVar6 - dVar7) {
        if (0.7853981633974483 < dVar6 - dVar7) {
          dVar6 = 1.0;
          uVar2 = uVar2 + 1;
          goto LAB_180007ef4;
        }
      }
      else {
        dVar6 = -1.0;
        uVar2 = uVar2 - 1;
LAB_180007ef4:
        dVar5 = dVar5 + dVar6;
        dVar7 = dVar5 * 6.077100506506192e-11;
        dVar6 = param_1 + dVar5 * -1.5707963267341256;
      }
      dVar4 = dVar6 - dVar7;
      *param_2 = dVar4;
    }
    if (0x3f0 < ((ulonglong)dVar4 >> 0x34 & 0x7ff)) goto LAB_180007f60;
    dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
    dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
    dVar4 = dVar8 - dVar7;
    *param_2 = dVar4;
    dVar6 = dVar8;
    if (0x3c < ((ulonglong)dVar4 >> 0x38 & 0x7f)) goto LAB_180007f60;
  }
  dVar6 = dVar8 - dVar5 * 2.0222662487111665e-21;
  dVar7 = dVar5 * 8.4784276603689e-32 - ((dVar8 - dVar6) - dVar5 * 2.0222662487111665e-21);
  dVar4 = dVar6 - dVar7;
  *param_2 = dVar4;
LAB_180007f60:
  param_2[1] = (dVar6 - dVar4) - dVar7;
  return uVar2;
}

