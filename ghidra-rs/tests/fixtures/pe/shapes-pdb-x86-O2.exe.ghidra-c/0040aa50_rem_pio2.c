
int __cdecl rem_pio2(double param_1,double (*param_2) [2])

{
  __const_f64 _Var1;
  __f64 _Var2;
  int iVar3;
  int iVar4;
  double *in_ECX;
  uint uVar5;
  double in_XMM0_Qa;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  double dVar10;
  uint uVar11;
  undefined8 in_stack_ffffff80;
  uint uStack_74;
  byte bStack_69;
  uint uStack_64;
  byte bStack_59;
  uint uStack_54;
  uint uStack_4c;
  uint uStack_44;
  double local_40;
  double local_38;
  double local_30 [4];
  
  uVar11 = (uint)((ulonglong)in_XMM0_Qa >> 0x20);
  uVar5 = uVar11 & 0x7fffffff;
  if (uVar5 < 0x400f6a7b) {
    if ((uVar11 & 0xfffff) != 0x921fb) {
      if (uVar5 < 0x4002d97d) {
        if ((longlong)in_XMM0_Qa < 0) {
          dVar8 = in_XMM0_Qa + 1.5707963267341256;
          dVar7 = 6.077100506506192e-11;
          iVar3 = -1;
        }
        else {
          dVar8 = in_XMM0_Qa + -1.5707963267341256;
          dVar7 = -6.077100506506192e-11;
          iVar3 = 1;
        }
      }
      else if ((longlong)in_XMM0_Qa < 0) {
        dVar8 = in_XMM0_Qa + 3.1415926534682512;
        dVar7 = 1.2154201013012384e-10;
        iVar3 = -2;
      }
      else {
        dVar8 = in_XMM0_Qa + -3.1415926534682512;
        dVar7 = -1.2154201013012384e-10;
        iVar3 = 2;
      }
      goto LAB_0040b12c;
    }
    dVar7 = in_XMM0_Qa * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    dVar9 = dVar7 * 6.077100506506192e-11;
    iVar3 = (int)dVar7;
    dVar8 = dVar7 * -1.5707963267341256 + in_XMM0_Qa;
    if (-0.7853981633974483 <= dVar8 - dVar9) {
      if (0.7853981633974483 < dVar8 - dVar9) {
        dVar7 = dVar7 + 1.0;
        iVar3 = iVar3 + 1;
        goto LAB_0040ac24;
      }
    }
    else {
      dVar7 = dVar7 + -1.0;
      iVar3 = iVar3 + -1;
LAB_0040ac24:
      dVar9 = dVar7 * 6.077100506506192e-11;
      dVar8 = in_XMM0_Qa + dVar7 * -1.5707963267341256;
    }
    dVar6 = dVar8 - dVar9;
    *in_ECX = dVar6;
    if ((int)((uVar5 >> 0x14) - ((uint)((ulonglong)dVar6 >> 0x34) & 0x7ff)) < 0x11)
    goto LAB_0040b041;
    dVar10 = dVar8 - dVar7 * 6.077100506303966e-11;
    dVar9 = dVar7 * 2.0222662487959506e-21 - ((dVar8 - dVar10) - dVar7 * 6.077100506303966e-11);
    dVar6 = dVar10 - dVar9;
    *in_ECX = dVar6;
    uStack_4c = (uint)((ulonglong)dVar6 >> 0x20);
LAB_0040ae32:
    dVar8 = dVar10;
    if ((int)((uVar5 >> 0x14) - (uStack_4c >> 0x14 & 0x7ff)) < 0x32) goto LAB_0040b041;
  }
  else {
    if (0x401c463b < uVar5) {
      if (0x413921fa < uVar5) {
        if (0x7fefffff < uVar5) {
          *in_ECX = in_XMM0_Qa - in_XMM0_Qa;
          in_ECX[1] = in_XMM0_Qa - in_XMM0_Qa;
          return 0;
        }
        dVar8 = (double)((ulonglong)in_XMM0_Qa & 0xfffffffffffff | 0x4160000000000000);
        local_30[0] = (double)(int)dVar8;
        dVar8 = (dVar8 - local_30[0]) * 16777216.0;
        local_30[1] = (double)(int)dVar8;
        local_30[2] = (dVar8 - local_30[1]) * 16777216.0;
        iVar3 = 2;
        do {
          iVar4 = iVar3;
          iVar3 = iVar4 + -1;
        } while (local_30[iVar4] == 0.0);
        _Var1.len = iVar4 + 1;
        _Var1.ptr = (double *)((uVar5 >> 0x14) - 0x416);
        _Var2.len = SUB84(in_XMM0_Qa,0);
        _Var2.ptr = (double *)0x1;
        iVar3 = rem_pio2_large(_Var1,_Var2,uVar11,(int)in_stack_ffffff80,
                               (uint)((ulonglong)in_stack_ffffff80 >> 0x20));
        if ((longlong)in_XMM0_Qa < 0) {
          *in_ECX = -local_40;
          in_ECX[1] = -local_38;
          return -iVar3;
        }
        *in_ECX = local_40;
        in_ECX[1] = local_38;
        return iVar3;
      }
      dVar7 = in_XMM0_Qa * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      dVar9 = dVar7 * 6.077100506506192e-11;
      iVar3 = (int)dVar7;
      dVar8 = dVar7 * -1.5707963267341256 + in_XMM0_Qa;
      if (-0.7853981633974483 <= dVar8 - dVar9) {
        if (0.7853981633974483 < dVar8 - dVar9) {
          dVar7 = dVar7 + 1.0;
          iVar3 = iVar3 + 1;
          goto LAB_0040ada1;
        }
      }
      else {
        dVar7 = dVar7 + -1.0;
        iVar3 = iVar3 + -1;
LAB_0040ada1:
        dVar9 = dVar7 * 6.077100506506192e-11;
        dVar8 = in_XMM0_Qa + dVar7 * -1.5707963267341256;
      }
      dVar6 = dVar8 - dVar9;
      *in_ECX = dVar6;
      if ((int)((uVar5 >> 0x14) - ((uint)((ulonglong)dVar6 >> 0x34) & 0x7ff)) < 0x11)
      goto LAB_0040b041;
      dVar10 = dVar8 - dVar7 * 6.077100506303966e-11;
      dVar9 = dVar7 * 2.0222662487959506e-21 - ((dVar8 - dVar10) - dVar7 * 6.077100506303966e-11);
      dVar6 = dVar10 - dVar9;
      *in_ECX = dVar6;
      uStack_4c = (uint)((ulonglong)dVar6 >> 0x20);
      goto LAB_0040ae32;
    }
    if (uVar5 < 0x4015fdbd) {
      if (uVar5 != 0x4012d97c) {
        if ((longlong)in_XMM0_Qa < 0) {
          dVar8 = in_XMM0_Qa + 4.712388980202377;
          dVar7 = 1.8231301519518578e-10;
          iVar3 = -3;
        }
        else {
          dVar8 = in_XMM0_Qa + -4.712388980202377;
          dVar7 = -1.8231301519518578e-10;
          iVar3 = 3;
        }
LAB_0040b12c:
        *in_ECX = dVar8 + dVar7;
        in_ECX[1] = (dVar8 - (dVar8 + dVar7)) + dVar7;
        return iVar3;
      }
      dVar7 = in_XMM0_Qa * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      dVar9 = dVar7 * 6.077100506506192e-11;
      iVar3 = (int)dVar7;
      dVar8 = dVar7 * -1.5707963267341256 + in_XMM0_Qa;
      if (-0.7853981633974483 <= dVar8 - dVar9) {
        if (0.7853981633974483 < dVar8 - dVar9) {
          dVar7 = dVar7 + 1.0;
          iVar3 = iVar3 + 1;
          goto LAB_0040afa8;
        }
      }
      else {
        dVar7 = dVar7 + -1.0;
        iVar3 = iVar3 + -1;
LAB_0040afa8:
        dVar9 = dVar7 * 6.077100506506192e-11;
        dVar8 = in_XMM0_Qa + dVar7 * -1.5707963267341256;
      }
      dVar6 = dVar8 - dVar9;
      *in_ECX = dVar6;
      uStack_64 = (uint)((ulonglong)dVar6 >> 0x20);
      if (0x3f0 < (uStack_64 & 0x7ff00000) >> 0x14) goto LAB_0040b041;
      dVar10 = dVar8 - dVar7 * 6.077100506303966e-11;
      dVar9 = dVar7 * 2.0222662487959506e-21 - ((dVar8 - dVar10) - dVar7 * 6.077100506303966e-11);
      dVar6 = dVar10 - dVar9;
      *in_ECX = dVar6;
      bStack_69 = (byte)((ulonglong)dVar6 >> 0x38);
      dVar8 = dVar10;
      if (0x3c < (bStack_69 & 0x7f)) goto LAB_0040b041;
    }
    else {
      if (uVar5 != 0x401921fb) {
        if ((longlong)in_XMM0_Qa < 0) {
          dVar8 = in_XMM0_Qa + 6.2831853069365025;
          dVar7 = 2.430840202602477e-10;
          iVar3 = -4;
        }
        else {
          dVar8 = in_XMM0_Qa + -6.2831853069365025;
          dVar7 = -2.430840202602477e-10;
          iVar3 = 4;
        }
        goto LAB_0040b12c;
      }
      dVar7 = in_XMM0_Qa * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      dVar9 = dVar7 * 6.077100506506192e-11;
      iVar3 = (int)dVar7;
      dVar8 = dVar7 * -1.5707963267341256 + in_XMM0_Qa;
      if (-0.7853981633974483 <= dVar8 - dVar9) {
        if (0.7853981633974483 < dVar8 - dVar9) {
          dVar7 = dVar7 + 1.0;
          iVar3 = iVar3 + 1;
          goto LAB_0040b066;
        }
      }
      else {
        dVar7 = dVar7 + -1.0;
        iVar3 = iVar3 + -1;
LAB_0040b066:
        dVar9 = dVar7 * 6.077100506506192e-11;
        dVar8 = in_XMM0_Qa + dVar7 * -1.5707963267341256;
      }
      dVar6 = dVar8 - dVar9;
      *in_ECX = dVar6;
      uStack_54 = (uint)((ulonglong)dVar6 >> 0x20);
      if (0x3f0 < (uStack_54 & 0x7ff00000) >> 0x14) goto LAB_0040b041;
      dVar10 = dVar8 - dVar7 * 6.077100506303966e-11;
      dVar9 = dVar7 * 2.0222662487959506e-21 - ((dVar8 - dVar10) - dVar7 * 6.077100506303966e-11);
      dVar6 = dVar10 - dVar9;
      *in_ECX = dVar6;
      bStack_59 = (byte)((ulonglong)dVar6 >> 0x38);
      dVar8 = dVar10;
      if (0x3c < (bStack_59 & 0x7f)) goto LAB_0040b041;
    }
  }
  dVar8 = dVar10 - dVar7 * 2.0222662487111665e-21;
  dVar9 = dVar7 * 8.4784276603689e-32 - ((dVar10 - dVar8) - dVar7 * 2.0222662487111665e-21);
  dVar6 = dVar8 - dVar9;
  *in_ECX = dVar6;
LAB_0040b041:
  in_ECX[1] = (dVar8 - dVar6) - dVar9;
  return iVar3;
}

