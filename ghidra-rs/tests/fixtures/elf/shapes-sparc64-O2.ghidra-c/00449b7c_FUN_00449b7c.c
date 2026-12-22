
/* WARNING: Removing unreachable block (ram,0x00449b7c) */
/* WARNING: Removing unreachable block (ram,0x0044a2d8) */
/* WARNING: Removing unreachable block (ram,0x00449db8) */
/* WARNING: Removing unreachable block (ram,0x0044a034) */
/* WARNING: Removing unreachable block (ram,0x0044a0a4) */
/* WARNING: Removing unreachable block (ram,0x0044a1fc) */
/* WARNING: Removing unreachable block (ram,0x0044a5f0) */
/* WARNING: Removing unreachable block (ram,0x0044a5b0) */
/* WARNING: Removing unreachable block (ram,0x0044a37c) */
/* WARNING: Removing unreachable block (ram,0x0044a33c) */
/* WARNING: Removing unreachable block (ram,0x0044a570) */
/* WARNING: Removing unreachable block (ram,0x0044a05c) */

double * FUN_00449b7c(double local_res7ef,double param_2,undefined8 param_3,double *param_4)

{
  longlong lVar1;
  double *pdVar2;
  ulonglong uVar3;
  uint uVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  char cVar10;
  byte bVar11;
  double local_res7d7 [3];
  double local_res7f7;
  
  uVar3 = (ulonglong)param_2 >> 0x20 & 0xffffffff7fffffff;
  uVar4 = (uint)uVar3;
  if (uVar4 < 0x400f6a7b) {
    if (((uint)((ulonglong)param_2 >> 0x20) & 0xfffff) != 0x921fb) {
      if (0x4002d97c < uVar4) {
        if ((longlong)param_2 < 0) {
          dVar6 = param_2 + 3.1415926534682512 + 1.2154201013012384e-10;
          *param_4 = dVar6;
          param_4[1] = ((param_2 + 3.1415926534682512) - dVar6) + 1.2154201013012384e-10;
          return (double *)0xfffffffffffffffe;
        }
        dVar6 = param_2 + -3.1415926534682512 + -1.2154201013012384e-10;
        *param_4 = dVar6;
        param_4[1] = ((param_2 + -3.1415926534682512) - dVar6) + -1.2154201013012384e-10;
        return (double *)0x2;
      }
      if ((longlong)param_2 < 0) {
        dVar6 = param_2 + 1.5707963267341256 + 6.077100506506192e-11;
        *param_4 = dVar6;
        param_4[1] = ((param_2 + 1.5707963267341256) - dVar6) + 6.077100506506192e-11;
        return (double *)0xffffffffffffffff;
      }
      dVar6 = param_2 + -1.5707963267341256 + -6.077100506506192e-11;
      *param_4 = dVar6;
      param_4[1] = ((param_2 + -1.5707963267341256) - dVar6) + -6.077100506506192e-11;
      return (double *)0x1;
    }
    dVar5 = param_2 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
    pdVar2 = (double *)((ulonglong)(longlong)dVar5 >> 0x20);
    dVar6 = param_2 + dVar5 * -1.5707963267341256;
    dVar7 = dVar5 * 6.077100506506192e-11;
    dVar9 = dVar6 - dVar7;
    cVar10 = (dVar9 < -0.7853981633974483) + (-0.7853981633974483 < dVar9) * '\x02' +
             NAN(dVar9) * '\x03';
    if ((cVar10 == '\0' || cVar10 == '\x02') || cVar10 == '\x03') {
      bVar11 = (dVar9 < 0.7853981633974483) + (0.7853981633974483 < dVar9) * '\x02' +
               NAN(dVar9) * '\x03';
      if (1 < bVar11 && bVar11 != 3) {
        dVar6 = 1.0;
        pdVar2 = (double *)((longlong)pdVar2 + 1);
        goto LAB_00449eac;
      }
    }
    else {
      dVar6 = -1.0;
      pdVar2 = (double *)((longlong)pdVar2 - 1);
LAB_00449eac:
      dVar5 = dVar5 + dVar6;
      dVar6 = param_2 + dVar5 * -1.5707963267341256;
      dVar7 = dVar5 * 6.077100506506192e-11;
    }
    dVar9 = dVar6 - dVar7;
    *param_4 = dVar9;
    if ((int)((int)(uVar3 >> 0x14) - ((uint)((ulonglong)dVar9 >> 0x34) & 0x7ff)) < 0x11)
    goto LAB_0044a564;
    dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
    dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
    dVar9 = dVar8 - dVar7;
    *param_4 = dVar9;
    uVar4 = (uint)((ulonglong)dVar9 >> 0x20);
LAB_0044a160:
    dVar6 = dVar8;
    if ((int)((int)(uVar3 >> 0x14) - (uVar4 >> 0x14 & 0x7ff)) < 0x32) goto LAB_0044a564;
  }
  else {
    if (0x401c463b < uVar4) {
      if (0x413921fa < uVar4) {
        if (0x7fefffff < uVar4) {
          *param_4 = param_2 - param_2;
          param_4[1] = param_2 - param_2;
          return (double *)0x0;
        }
        dVar6 = (double)((ulonglong)param_2 & 0xfffffffffffff | 0x4160000000000000);
        local_res7d7[0] = (double)(int)((ulonglong)(longlong)dVar6 >> 0x20);
        dVar6 = (dVar6 - local_res7d7[0]) * 16777216.0;
        local_res7d7[1] = (double)(int)((ulonglong)(longlong)dVar6 >> 0x20);
        local_res7d7[2] = (dVar6 - local_res7d7[1]) * 16777216.0;
        lVar1 = 4;
        dVar6 = (double)fzerod();
        do {
          dVar5 = local_res7d7[lVar1 - 2U & 0xffffffff];
          lVar1 = lVar1 + -1;
        } while ((char)((dVar5 < dVar6) + (dVar6 < dVar5) * '\x02' +
                       (NAN(dVar5) || NAN(dVar6)) * '\x03') == '\0');
        pdVar2 = local_res7d7;
        FUN_00445600(pdVar2,&local_res7ef,(uVar3 >> 0x14) - 0x416,lVar1,1);
        if ((longlong)param_2 < 0) {
          *param_4 = -local_res7ef;
          param_4[1] = -local_res7f7;
          return (double *)-(longlong)pdVar2;
        }
        *param_4 = local_res7ef;
        param_4[1] = local_res7f7;
        return pdVar2;
      }
      dVar5 = param_2 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      pdVar2 = (double *)((ulonglong)(longlong)dVar5 >> 0x20);
      dVar6 = param_2 + dVar5 * -1.5707963267341256;
      dVar7 = dVar5 * 6.077100506506192e-11;
      dVar9 = dVar6 - dVar7;
      cVar10 = (dVar9 < -0.7853981633974483) + (-0.7853981633974483 < dVar9) * '\x02' +
               NAN(dVar9) * '\x03';
      if ((cVar10 == '\0' || cVar10 == '\x02') || cVar10 == '\x03') {
        bVar11 = (dVar9 < 0.7853981633974483) + (0.7853981633974483 < dVar9) * '\x02' +
                 NAN(dVar9) * '\x03';
        if (1 < bVar11 && bVar11 != 3) {
          dVar6 = 1.0;
          pdVar2 = (double *)((longlong)pdVar2 + 1);
          goto LAB_0044a0dc;
        }
      }
      else {
        dVar6 = -1.0;
        pdVar2 = (double *)((longlong)pdVar2 - 1);
LAB_0044a0dc:
        dVar5 = dVar5 + dVar6;
        dVar6 = param_2 + dVar5 * -1.5707963267341256;
        dVar7 = dVar5 * 6.077100506506192e-11;
      }
      dVar9 = dVar6 - dVar7;
      *param_4 = dVar9;
      if ((int)((int)(uVar3 >> 0x14) - ((uint)((ulonglong)dVar9 >> 0x34) & 0x7ff)) < 0x11)
      goto LAB_0044a564;
      dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
      dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
      dVar9 = dVar8 - dVar7;
      *param_4 = dVar9;
      uVar4 = (uint)((ulonglong)dVar9 >> 0x20);
      goto LAB_0044a160;
    }
    if (uVar4 < 0x4015fdbd) {
      if (uVar4 != 0x4012d97c) {
        if ((longlong)param_2 < 0) {
          dVar6 = param_2 + 4.712388980202377 + 1.8231301519518578e-10;
          *param_4 = dVar6;
          param_4[1] = ((param_2 + 4.712388980202377) - dVar6) + 1.8231301519518578e-10;
          return (double *)0xfffffffffffffffd;
        }
        dVar6 = param_2 + -4.712388980202377 + -1.8231301519518578e-10;
        *param_4 = dVar6;
        param_4[1] = ((param_2 + -4.712388980202377) - dVar6) + -1.8231301519518578e-10;
        return (double *)0x3;
      }
      dVar5 = param_2 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      pdVar2 = (double *)((ulonglong)(longlong)dVar5 >> 0x20);
      dVar6 = param_2 + dVar5 * -1.5707963267341256;
      dVar7 = dVar5 * 6.077100506506192e-11;
      dVar9 = dVar6 - dVar7;
      cVar10 = (dVar9 < -0.7853981633974483) + (-0.7853981633974483 < dVar9) * '\x02' +
               NAN(dVar9) * '\x03';
      if ((cVar10 == '\0' || cVar10 == '\x02') || cVar10 == '\x03') {
        bVar11 = (dVar9 < 0.7853981633974483) + (0.7853981633974483 < dVar9) * '\x02' +
                 NAN(dVar9) * '\x03';
        if (1 < bVar11 && bVar11 != 3) {
          dVar6 = 1.0;
          pdVar2 = (double *)((longlong)pdVar2 + 1);
          goto LAB_0044a3b4;
        }
      }
      else {
        dVar6 = -1.0;
        pdVar2 = (double *)((longlong)pdVar2 - 1);
LAB_0044a3b4:
        dVar5 = dVar5 + dVar6;
        dVar6 = param_2 + dVar5 * -1.5707963267341256;
        dVar7 = dVar5 * 6.077100506506192e-11;
      }
      dVar9 = dVar6 - dVar7;
      *param_4 = dVar9;
      if (0x3f0fffffffffffff < ((ulonglong)dVar9 & 0x7ff0000000000000)) goto LAB_0044a564;
      dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
      dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
      dVar9 = dVar8 - dVar7;
      *param_4 = dVar9;
    }
    else {
      if (uVar4 != 0x401921fb) {
        if ((longlong)param_2 < 0) {
          dVar6 = param_2 + 6.2831853069365025 + 2.430840202602477e-10;
          *param_4 = dVar6;
          param_4[1] = ((param_2 + 6.2831853069365025) - dVar6) + 2.430840202602477e-10;
          return (double *)0xfffffffffffffffc;
        }
        dVar6 = param_2 + -6.2831853069365025 + -2.430840202602477e-10;
        *param_4 = dVar6;
        param_4[1] = ((param_2 + -6.2831853069365025) - dVar6) + -2.430840202602477e-10;
        return (double *)0x4;
      }
      dVar5 = param_2 * 0.6366197723675814 + 6755399441055744.0 + -6755399441055744.0;
      pdVar2 = (double *)((ulonglong)(longlong)dVar5 >> 0x20);
      dVar6 = param_2 + dVar5 * -1.5707963267341256;
      dVar7 = dVar5 * 6.077100506506192e-11;
      dVar9 = dVar6 - dVar7;
      cVar10 = (dVar9 < -0.7853981633974483) + (-0.7853981633974483 < dVar9) * '\x02' +
               NAN(dVar9) * '\x03';
      if ((cVar10 == '\0' || cVar10 == '\x02') || cVar10 == '\x03') {
        bVar11 = (dVar9 < 0.7853981633974483) + (0.7853981633974483 < dVar9) * '\x02' +
                 NAN(dVar9) * '\x03';
        if (1 < bVar11 && bVar11 != 3) {
          dVar6 = 1.0;
          pdVar2 = (double *)((longlong)pdVar2 + 1);
          goto LAB_0044a488;
        }
      }
      else {
        dVar6 = -1.0;
        pdVar2 = (double *)((longlong)pdVar2 - 1);
LAB_0044a488:
        dVar5 = dVar5 + dVar6;
        dVar6 = param_2 + dVar5 * -1.5707963267341256;
        dVar7 = dVar5 * 6.077100506506192e-11;
      }
      dVar9 = dVar6 - dVar7;
      *param_4 = dVar9;
      if (0x3f0fffffffffffff < ((ulonglong)dVar9 & 0x7ff0000000000000)) goto LAB_0044a564;
      dVar8 = dVar6 - dVar5 * 6.077100506303966e-11;
      dVar7 = dVar5 * 2.0222662487959506e-21 - ((dVar6 - dVar8) - dVar5 * 6.077100506303966e-11);
      dVar9 = dVar8 - dVar7;
      *param_4 = dVar9;
    }
    dVar6 = dVar8;
    if (0x3cffffffffffffff < ((ulonglong)dVar9 & 0x7f00000000000000)) goto LAB_0044a564;
  }
  dVar6 = dVar8 - dVar5 * 2.0222662487111665e-21;
  dVar7 = dVar5 * 8.4784276603689e-32 - ((dVar8 - dVar6) - dVar5 * 2.0222662487111665e-21);
  dVar9 = dVar6 - dVar7;
  *param_4 = dVar9;
LAB_0044a564:
  param_4[1] = (dVar6 - dVar9) - dVar7;
  return pdVar2;
}

