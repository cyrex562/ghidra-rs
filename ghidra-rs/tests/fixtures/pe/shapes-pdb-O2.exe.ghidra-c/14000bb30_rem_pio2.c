
int __cdecl rem_pio2(double param_1,double (*param_2) [2])

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  __const_f64 local_40;
  double local_30;
  __f64 local_28;
  
  uVar2 = (uint)((ulonglong)param_1 >> 0x20);
  uVar3 = uVar2 & 0x7fffffff;
  if (uVar3 < 0x400f6a7b) {
    if ((uVar2 & 0xfffff) != 0x921fb) {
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
LAB_14000bc20:
    dVar5 = param_1 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    iVar1 = (int)dVar5;
    dVar6 = dVar5 * -1.5707963267341256 + param_1;
    dVar7 = dVar5 * 6.077100506506192e-11;
    if (-0.7853981633974483 <= dVar6 - dVar7) {
      if (0.7853981633974483 < dVar6 - dVar7) {
        iVar1 = iVar1 + 1;
        dVar5 = dVar5 + 1.0;
        goto LAB_14000bc94;
      }
    }
    else {
      iVar1 = iVar1 + -1;
      dVar5 = dVar5 + -1.0;
LAB_14000bc94:
      dVar6 = param_1 + dVar5 * -1.5707963267341256;
      dVar7 = dVar5 * 6.077100506506192e-11;
    }
    dVar4 = dVar6 - dVar7;
    (*param_2)[0] = dVar4;
    if ((int)((uVar3 >> 0x14) - ((uint)((ulonglong)dVar4 >> 0x34) & 0x7ff)) < 0x11)
    goto LAB_14000bf22;
    dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
    dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
    dVar4 = dVar8 - dVar7;
    (*param_2)[0] = dVar4;
    dVar6 = dVar8;
    if ((int)((uVar3 >> 0x14) - ((uint)((ulonglong)dVar4 >> 0x34) & 0x7ff)) < 0x32)
    goto LAB_14000bf22;
  }
  else {
    if (0x401c463b < uVar3) {
      if (0x413921fa < uVar3) {
        if (0x7fefffff < uVar3) {
          (*param_2)[0] = param_1 - param_1;
          (*param_2)[1] = param_1 - param_1;
          return 0;
        }
        dVar7 = (double)((ulonglong)param_1 & 0xfffffffffffff | 0x4160000000000000);
        dVar5 = (double)(int)dVar7;
        dVar7 = (dVar7 - dVar5) * 16777216.0;
        dVar6 = (double)(int)dVar7;
        local_40.len._0_4_ = SUB84(dVar6,0);
        local_40.ptr = (double *)dVar5;
        local_40.len._4_4_ = (int)((ulonglong)dVar6 >> 0x20);
        local_30 = (dVar7 - dVar6) * 16777216.0;
        iVar1 = 4;
        do {
          uVar2 = iVar1 - 2;
          iVar1 = iVar1 + -1;
        } while ((double)(&local_40.ptr)[uVar2] == 0.0);
        iVar1 = rem_pio2_large(&local_40,&local_28,(uVar3 >> 0x14) - 0x416,iVar1,1);
        if ((longlong)param_1 < 0) {
          (*param_2)[0] = -(double)local_28.ptr;
          (*param_2)[1] = -(double)local_28.len;
          return -iVar1;
        }
        (*param_2)[0] = (double)local_28.ptr;
        (*param_2)[1] = (double)local_28.len;
        return iVar1;
      }
      goto LAB_14000bc20;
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
    }
    else if (uVar3 != 0x401921fb) {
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
    iVar1 = (int)dVar5;
    dVar6 = dVar5 * -1.5707963267341256 + param_1;
    dVar7 = dVar5 * 6.077100506506192e-11;
    if (-0.7853981633974483 <= dVar6 - dVar7) {
      if (0.7853981633974483 < dVar6 - dVar7) {
        iVar1 = iVar1 + 1;
        dVar5 = dVar5 + 1.0;
        goto LAB_14000be8e;
      }
    }
    else {
      iVar1 = iVar1 + -1;
      dVar5 = dVar5 + -1.0;
LAB_14000be8e:
      dVar6 = param_1 + dVar5 * -1.5707963267341256;
      dVar7 = dVar5 * 6.077100506506192e-11;
    }
    dVar4 = dVar6 - dVar7;
    (*param_2)[0] = dVar4;
    if (0x3f0 < ((uint)((ulonglong)dVar4 >> 0x34) & 0x7ff)) goto LAB_14000bf22;
    dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
    dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
    dVar4 = dVar8 - dVar7;
    (*param_2)[0] = dVar4;
    dVar6 = dVar8;
    if (0x3c < ((byte)((ulonglong)dVar4 >> 0x38) & 0x7f)) goto LAB_14000bf22;
  }
  dVar6 = dVar8 - dVar5 * 2.0222662487111665e-21;
  dVar7 = dVar5 * 8.4784276603689e-32 - ((dVar8 - dVar6) - dVar5 * 2.0222662487111665e-21);
  dVar4 = dVar6 - dVar7;
  (*param_2)[0] = dVar4;
LAB_14000bf22:
  (*param_2)[1] = (dVar6 - dVar4) - dVar7;
  return iVar1;
}

