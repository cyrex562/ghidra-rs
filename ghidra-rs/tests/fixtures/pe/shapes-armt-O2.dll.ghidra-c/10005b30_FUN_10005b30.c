
uint FUN_10005b30(double *param_1)

{
  double *pdVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint in_fpscr;
  double in_d0;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  double local_38;
  double local_30;
  double local_28 [3];
  
  uVar4 = (uint)((ulonglong)in_d0 >> 0x20);
  uVar2 = uVar4 & 0x7fffffff;
  if (uVar2 < 0x400f6a7b) {
    if ((uVar4 & 0xfffff) != 0x921fb) {
      if (uVar2 < 0x4002d97d) {
        if ((longlong)in_d0 < 0) {
          dVar5 = 1.5707963267341256;
          uVar4 = 0xffffffff;
          dVar6 = 6.077100506506192e-11;
        }
        else {
          dVar5 = -1.5707963267341256;
          uVar4 = 1;
          dVar6 = -6.077100506506192e-11;
        }
      }
      else if ((longlong)in_d0 < 0) {
        dVar5 = 3.1415926534682512;
        uVar4 = 0xfffffffe;
        dVar6 = 1.2154201013012384e-10;
      }
      else {
        dVar5 = -3.1415926534682512;
        uVar4 = 2;
        dVar6 = -1.2154201013012384e-10;
      }
      goto LAB_10005e8e;
    }
LAB_10005bc2:
    dVar8 = in_d0 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    dVar5 = in_d0 + dVar8 * -1.5707963267341256;
    dVar6 = dVar8 * 6.077100506506192e-11;
    uVar4 = (uint)(longlong)dVar8;
    if (-0.7853981633974483 <= dVar5 - dVar6) {
      if (0.7853981633974483 < dVar5 - dVar6) {
        uVar4 = uVar4 + 1;
        dVar8 = dVar8 + 1.0;
        dVar5 = in_d0 + dVar8 * -1.5707963267341256;
        dVar6 = dVar8 * 6.077100506506192e-11;
      }
    }
    else {
      uVar4 = uVar4 - 1;
      dVar8 = dVar8 + -1.0;
      dVar5 = in_d0 + dVar8 * -1.5707963267341256;
      dVar6 = dVar8 * 6.077100506506192e-11;
    }
    dVar7 = dVar5 - dVar6;
    *param_1 = dVar7;
    if (0x10 < (int)((uVar2 >> 0x14) - (((uint)((ulonglong)dVar7 >> 0x20) & 0x7fffffff) >> 0x14))) {
      dVar9 = dVar5 - dVar8 * 6.077100506303966e-11;
      dVar6 = dVar8 * 2.0222662487959506e-21 - ((dVar5 - dVar9) - dVar8 * 6.077100506303966e-11);
      dVar7 = dVar9 - dVar6;
      *param_1 = dVar7;
      dVar5 = dVar9;
      if (0x31 < (int)((uVar2 >> 0x14) - (((uint)((ulonglong)dVar7 >> 0x20) & 0x7fffffff) >> 0x14)))
      goto LAB_10005d1a;
    }
  }
  else {
    if (0x401c463b < uVar2) {
      if (0x413921fa < uVar2) {
        if (uVar2 < 0x7ff00000) {
          pdVar1 = local_28;
          dVar6 = (double)(((ulonglong)(uVar4 & 0xfffff | 0x41600000) << 0x20) +
                          ((ulonglong)in_d0 & 0xffffffff));
          iVar3 = 4;
          local_38 = (double)VectorSignedToFloat((int)(longlong)dVar6,(byte)(in_fpscr >> 0x16) & 3);
          dVar6 = (dVar6 - local_38) * 16777216.0;
          local_30 = (double)VectorSignedToFloat((int)(longlong)dVar6,(byte)(in_fpscr >> 0x16) & 3);
          local_28[0] = (dVar6 - local_30) * 16777216.0;
          do {
            dVar6 = *pdVar1;
            pdVar1 = pdVar1 + -1;
            iVar3 = iVar3 + -1;
          } while (dVar6 == 0.0);
          uVar2 = FUN_100060c0(&local_38,local_28 + 1,(uVar2 >> 0x14) - 0x416,iVar3,1);
          if ((longlong)in_d0 < 0) {
            local_28[1] = -local_28[1];
            uVar2 = -uVar2;
            local_28[2] = -local_28[2];
          }
          *param_1 = local_28[1];
          param_1[1] = local_28[2];
          return uVar2;
        }
        dVar6 = in_d0 - in_d0;
        uVar4 = 0;
        *param_1 = dVar6;
        goto LAB_10005ea2;
      }
      goto LAB_10005bc2;
    }
    if (uVar2 < 0x4015fdbd) {
      if (uVar2 != 0x4012d97c) {
        if ((longlong)in_d0 < 0) {
          dVar5 = 4.712388980202377;
          uVar4 = 0xfffffffd;
          dVar6 = 1.8231301519518578e-10;
        }
        else {
          dVar5 = -4.712388980202377;
          uVar4 = 3;
          dVar6 = -1.8231301519518578e-10;
        }
LAB_10005e8e:
        dVar8 = in_d0 + dVar5 + dVar6;
        dVar6 = ((in_d0 + dVar5) - dVar8) + dVar6;
        *param_1 = dVar8;
        goto LAB_10005ea2;
      }
    }
    else if (uVar2 != 0x401921fb) {
      if ((longlong)in_d0 < 0) {
        dVar5 = 6.2831853069365025;
        uVar4 = 0xfffffffc;
        dVar6 = 2.430840202602477e-10;
      }
      else {
        dVar5 = -6.2831853069365025;
        uVar4 = 4;
        dVar6 = -2.430840202602477e-10;
      }
      goto LAB_10005e8e;
    }
    dVar8 = in_d0 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    dVar5 = in_d0 + dVar8 * -1.5707963267341256;
    dVar6 = dVar8 * 6.077100506506192e-11;
    uVar4 = (uint)(longlong)dVar8;
    if (-0.7853981633974483 <= dVar5 - dVar6) {
      if (0.7853981633974483 < dVar5 - dVar6) {
        uVar4 = uVar4 + 1;
        dVar8 = dVar8 + 1.0;
        dVar5 = in_d0 + dVar8 * -1.5707963267341256;
        dVar6 = dVar8 * 6.077100506506192e-11;
      }
    }
    else {
      uVar4 = uVar4 - 1;
      dVar8 = dVar8 + -1.0;
      dVar5 = in_d0 + dVar8 * -1.5707963267341256;
      dVar6 = dVar8 * 6.077100506506192e-11;
    }
    dVar7 = dVar5 - dVar6;
    *param_1 = dVar7;
    if (((uint)((ulonglong)dVar7 >> 0x20) & 0x7ff00000) < 0x3f100000) {
      dVar9 = dVar5 - dVar8 * 6.077100506303966e-11;
      dVar6 = dVar8 * 2.0222662487959506e-21 - ((dVar5 - dVar9) - dVar8 * 6.077100506303966e-11);
      dVar7 = dVar9 - dVar6;
      *param_1 = dVar7;
      dVar5 = dVar9;
      if (0x3c < ((uint)((ulonglong)dVar7 >> 0x20) & 0x7fffffff) >> 0x18) goto LAB_10005e6a;
LAB_10005d1a:
      dVar5 = dVar9 - dVar8 * 2.0222662487111665e-21;
      dVar6 = dVar8 * 8.4784276603689e-32 - ((dVar9 - dVar5) - dVar8 * 2.0222662487111665e-21);
      dVar7 = dVar5 - dVar6;
      *param_1 = dVar7;
    }
  }
LAB_10005e6a:
  dVar6 = (dVar5 - dVar7) - dVar6;
LAB_10005ea2:
  param_1[1] = dVar6;
  return uVar4;
}

