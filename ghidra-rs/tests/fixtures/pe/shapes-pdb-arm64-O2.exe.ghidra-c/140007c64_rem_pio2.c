
int rem_pio2(double param_1,double (*param_2) [2])

{
  uint uVar1;
  int in_w5;
  ulong64 in_x6;
  int iVar2;
  uint uVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  __const_f64 _Var9;
  __f64 _Var10;
  double local_48 [4];
  double local_28;
  
  uVar1 = (uint)((ulonglong)param_1 >> 0x20);
  uVar3 = uVar1 & 0x7fffffff;
  if (uVar3 < 0x400f6a7b) {
    if ((uVar1 & 0xfffff) != 0x921fb) {
      if (0x4002d97c < uVar3) {
        if ((longlong)param_1 < 0) {
          dVar5 = param_1 + 3.1415926534682512 + 1.2154201013012384e-10;
          (*param_2)[0] = dVar5;
          (*param_2)[1] = ((param_1 + 3.1415926534682512) - dVar5) + 1.2154201013012384e-10;
          return -2;
        }
        dVar5 = param_1 + -3.1415926534682512 + -1.2154201013012384e-10;
        (*param_2)[0] = dVar5;
        (*param_2)[1] = ((param_1 + -3.1415926534682512) - dVar5) + -1.2154201013012384e-10;
        return 2;
      }
      if ((longlong)param_1 < 0) {
        dVar5 = param_1 + 1.5707963267341256 + 6.077100506506192e-11;
        (*param_2)[0] = dVar5;
        (*param_2)[1] = ((param_1 + 1.5707963267341256) - dVar5) + 6.077100506506192e-11;
        return -1;
      }
      dVar5 = param_1 + -1.5707963267341256 + -6.077100506506192e-11;
      (*param_2)[0] = dVar5;
      (*param_2)[1] = ((param_1 + -1.5707963267341256) - dVar5) + -6.077100506506192e-11;
      return 1;
    }
LAB_140007d84:
    dVar5 = param_1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    dVar7 = dVar5 * 6.077100506506192e-11;
    iVar2 = (int)dVar5;
    dVar6 = param_1 + dVar5 * -1.5707963267341256;
    if (-0.7853981633974483 <= dVar6 - dVar7) {
      if (0.7853981633974483 < dVar6 - dVar7) {
        dVar6 = 1.0;
        iVar2 = iVar2 + 1;
        goto LAB_140007e00;
      }
    }
    else {
      dVar6 = -1.0;
      iVar2 = iVar2 + -1;
LAB_140007e00:
      dVar5 = dVar5 + dVar6;
      dVar7 = dVar5 * 6.077100506506192e-11;
      dVar6 = param_1 + dVar5 * -1.5707963267341256;
    }
    dVar4 = dVar6 - dVar7;
    (*param_2)[0] = dVar4;
    if ((int)((uVar3 >> 0x14) - ((uint)((ulonglong)dVar4 >> 0x34) & 0x7ff)) < 0x11)
    goto LAB_140008170;
    dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
    dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
    dVar4 = dVar8 - dVar7;
    (*param_2)[0] = dVar4;
    dVar6 = dVar8;
    if ((int)((uVar3 >> 0x14) - ((uint)((ulonglong)dVar4 >> 0x34) & 0x7ff)) < 0x32)
    goto LAB_140008170;
  }
  else {
    if (0x401c463b < uVar3) {
      if (0x413921fa < uVar3) {
        if (0x7fe < uVar3 >> 0x14) {
          (*param_2)[0] = param_1 - param_1;
          (*param_2)[1] = param_1 - param_1;
          return 0;
        }
        dVar5 = (double)((ulonglong)param_1 & 0xfffffffffffff | 0x4160000000000000);
        iVar2 = 4;
        local_48[0] = (double)(int)dVar5;
        dVar5 = dVar5 - local_48[0];
        local_48[1] = (double)(int)(dVar5 * 16777216.0);
        local_48[2] = (dVar5 * 16777216.0 - local_48[1]) * 16777216.0;
        do {
          uVar1 = iVar2 - 2;
          iVar2 = iVar2 + -1;
        } while (local_48[uVar1] == 0.0);
        _Var10.ptr = (ulonglong)((uVar3 >> 0x14) - 0x416);
        _Var9.len = (ulong64)(local_48 + 3);
        _Var9.ptr = local_48;
        _Var10.len._0_4_ = iVar2;
        _Var10.len._4_4_ = 0;
        iVar2 = rem_pio2_large(_Var9,_Var10,1,in_w5,in_x6);
        if ((longlong)param_1 < 0) {
          (*param_2)[0] = -local_48[3];
          (*param_2)[1] = -local_28;
          return -iVar2;
        }
        (*param_2)[0] = local_48[3];
        (*param_2)[1] = local_28;
        return iVar2;
      }
      goto LAB_140007d84;
    }
    if (uVar3 < 0x4015fdbd) {
      if (uVar3 != 0x4012d97c) {
        if ((longlong)param_1 < 0) {
          dVar5 = param_1 + 4.712388980202377 + 1.8231301519518578e-10;
          (*param_2)[0] = dVar5;
          (*param_2)[1] = ((param_1 + 4.712388980202377) - dVar5) + 1.8231301519518578e-10;
          return -3;
        }
        dVar5 = param_1 + -4.712388980202377 + -1.8231301519518578e-10;
        (*param_2)[0] = dVar5;
        (*param_2)[1] = ((param_1 + -4.712388980202377) - dVar5) + -1.8231301519518578e-10;
        return 3;
      }
      dVar5 = param_1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      dVar7 = dVar5 * 6.077100506506192e-11;
      iVar2 = (int)dVar5;
      dVar6 = param_1 + dVar5 * -1.5707963267341256;
      if (-0.7853981633974483 <= dVar6 - dVar7) {
        if (0.7853981633974483 < dVar6 - dVar7) {
          dVar6 = 1.0;
          iVar2 = iVar2 + 1;
          goto LAB_1400080c0;
        }
      }
      else {
        dVar6 = -1.0;
        iVar2 = iVar2 + -1;
LAB_1400080c0:
        dVar5 = dVar5 + dVar6;
        dVar7 = dVar5 * 6.077100506506192e-11;
        dVar6 = param_1 + dVar5 * -1.5707963267341256;
      }
      dVar4 = dVar6 - dVar7;
      (*param_2)[0] = dVar4;
    }
    else {
      if (uVar3 != 0x401921fb) {
        if ((longlong)param_1 < 0) {
          dVar5 = param_1 + 6.2831853069365025 + 2.430840202602477e-10;
          (*param_2)[0] = dVar5;
          (*param_2)[1] = ((param_1 + 6.2831853069365025) - dVar5) + 2.430840202602477e-10;
          return -4;
        }
        dVar5 = param_1 + -6.2831853069365025 + -2.430840202602477e-10;
        (*param_2)[0] = dVar5;
        (*param_2)[1] = ((param_1 + -6.2831853069365025) - dVar5) + -2.430840202602477e-10;
        return 4;
      }
      dVar5 = param_1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      dVar7 = dVar5 * 6.077100506506192e-11;
      iVar2 = (int)dVar5;
      dVar6 = param_1 + dVar5 * -1.5707963267341256;
      if (-0.7853981633974483 <= dVar6 - dVar7) {
        if (0.7853981633974483 < dVar6 - dVar7) {
          dVar6 = 1.0;
          iVar2 = iVar2 + 1;
          goto LAB_140008104;
        }
      }
      else {
        dVar6 = -1.0;
        iVar2 = iVar2 + -1;
LAB_140008104:
        dVar5 = dVar5 + dVar6;
        dVar7 = dVar5 * 6.077100506506192e-11;
        dVar6 = param_1 + dVar5 * -1.5707963267341256;
      }
      dVar4 = dVar6 - dVar7;
      (*param_2)[0] = dVar4;
    }
    if (0x3f0 < ((ulonglong)dVar4 >> 0x34 & 0x7ff)) goto LAB_140008170;
    dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
    dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
    dVar4 = dVar8 - dVar7;
    (*param_2)[0] = dVar4;
    dVar6 = dVar8;
    if (0x3c < ((ulonglong)dVar4 >> 0x38 & 0x7f)) goto LAB_140008170;
  }
  dVar6 = dVar8 - dVar5 * 2.0222662487111665e-21;
  dVar7 = dVar5 * 8.4784276603689e-32 - ((dVar8 - dVar6) - dVar5 * 2.0222662487111665e-21);
  dVar4 = dVar6 - dVar7;
  (*param_2)[0] = dVar4;
LAB_140008170:
  (*param_2)[1] = (dVar6 - dVar4) - dVar7;
  return iVar2;
}

