
/* WARNING: Removing unreachable block (ram,0x0047a34c) */
/* WARNING: Removing unreachable block (ram,0x0047a664) */
/* WARNING: Removing unreachable block (ram,0x0047a1a0) */
/* WARNING: Removing unreachable block (ram,0x0047a378) */
/* WARNING: Removing unreachable block (ram,0x0047a1e4) */

uint * __fixunsdfei(undefined8 param_1,undefined8 param_2,double param_3,uint *param_4,
                   ulonglong param_5)

{
  int iVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  sbyte sVar5;
  uint *puVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  byte *pbVar12;
  double dVar13;
  byte bVar14;
  
  uVar2 = param_5;
  if (param_5 == 0) {
    puVar6 = param_4;
    uVar8 = 1;
  }
  else {
    lVar4 = ((param_5 + 7 & 0x1fff8) >> 3) - 1;
    puVar6 = (uint *)0x10;
    if ((int)lVar4 != 0) {
      puVar6 = (uint *)(lVar4 << 0x30);
      __clzdi2();
    }
    uVar10 = 1L << (0x10U - (char)puVar6 & 0x1f) & 0xffffffff0001ffff;
    uVar8 = 0x10;
    if ((uint)uVar10 < 0x10) {
      uVar8 = uVar10;
    }
  }
  uVar11 = (((param_5 & 0xfff8) >> 3) + (ulonglong)((param_5 & 7) != 0) + uVar8) - 1 & -uVar8;
  uVar8 = uVar11 & 0xffff;
  uVar10 = uVar8 >> 2;
  if (uVar10 < 2) {
    if (uVar10 == 0) {
      return param_4;
    }
    if (uVar10 == 1) {
      uVar9 = (uint)((ulonglong)(longlong)(param_3 - 2147483648.0) >> 0x20) ^ 0x80000000;
      if ((char)((param_3 < 2147483648.0) + (2147483648.0 < param_3) * '\x02' +
                NAN(param_3) * '\x03') == '\x01') {
        uVar9 = (uint)((ulonglong)(longlong)param_3 >> 0x20);
      }
      *param_4 = uVar9;
      return param_4;
    }
  }
  else {
    if (uVar10 == 4) {
      __fixunsdfti(param_3);
      *param_4 = (uint)((ulonglong)puVar6 >> 0x20);
      param_4[1] = (uint)puVar6;
      param_4[2] = (uint)(uVar2 >> 0x20);
      param_4[3] = (uint)uVar2;
      return param_4;
    }
    if (uVar10 == 3) {
      __fixunsdfti(param_3);
      *param_4 = (uint)puVar6;
      param_4[1] = (uint)(uVar2 >> 0x20);
      param_4[2] = (uint)uVar2;
      return param_4;
    }
    if (uVar10 == 2) {
      uVar2 = (longlong)(param_3 - 9.223372036854776e+18) ^ 0x8000000000000000;
      if ((char)((param_3 < 9.223372036854776e+18) + (9.223372036854776e+18 < param_3) * '\x02' +
                NAN(param_3) * '\x03') == '\x01') {
        uVar2 = (longlong)param_3;
      }
      *param_4 = (uint)(uVar2 >> 0x20);
      param_4[1] = (uint)uVar2;
      return param_4;
    }
  }
  uVar2 = (ulonglong)param_3 >> 0x34 & 0x7ff;
  iVar1 = (int)uVar2;
  if (iVar1 == 0x7ff) {
LAB_0047a534:
    lVar4 = 0;
    dVar13 = param_3;
  }
  else if (iVar1 == 0) {
    if (((ulonglong)param_3 & 0xfffffffffffff) == 0) goto LAB_0047a534;
    uVar2 = (ulonglong)param_3 | ((ulonglong)param_3 & 0xffffffffffffe) >> 1;
    uVar2 = uVar2 | (uVar2 & 0xffffffffffffc) >> 2;
    uVar2 = uVar2 | (uVar2 & 0xffffffffffff0) >> 4;
    uVar2 = uVar2 | (uVar2 & 0xfffffffffff00) >> 8;
    uVar2 = uVar2 | (uVar2 & 0xfffffffff0000) >> 0x10;
    uVar2 = uVar2 | (uVar2 & 0xfffff00000000) >> 0x20;
    uVar2 = (~uVar2 & 0xfffffffffffff) - ((uVar2 ^ 0xffffffffffffffff) >> 1 & 0x5555555555555);
    uVar2 = (uVar2 & 0x3333333333333333) + (uVar2 >> 2 & 0x3333333333333333);
    uVar10 = (uVar2 + (uVar2 >> 4) & 0xf0f0f0f0f0f0f0f) * 0x101010101010101;
    bVar14 = (byte)(uVar10 >> 0x38);
    uVar2 = 0;
    if (bVar14 < 0x33) {
      uVar2 = (longlong)param_3 << (bVar14 + 1 & 0x3f) & 0xfffffffffffff;
    }
    lVar4 = -0x3fe - (uVar10 >> 0x38);
    dVar13 = (double)((ulonglong)param_3 & 0x8000000000000000 | uVar2 | 0x3fe0000000000000);
  }
  else {
    dVar13 = (double)((ulonglong)param_3 & 0x800fffffffffffff | 0x3fe0000000000000);
    lVar4 = uVar2 - 0x3fe;
  }
  lVar3 = 0x35;
  if (0x35 < (int)lVar4) {
    lVar3 = lVar4;
  }
  uVar2 = lVar3 + 0x7fffffcb;
  if (((0x35 < (int)lVar4) && (param_3 = dVar13, (char)(NAN(dVar13) * '\x03') != '\x03')) &&
     ((ulonglong)ABS(dVar13) < 0x7ff0000000000000)) {
    uVar7 = (longlong)dVar13 * 2;
    uVar10 = (ulonglong)ABS(dVar13) >> 0x34;
    if (uVar10 == 0) {
      if (uVar7 == 0) {
        uVar7 = 0x40;
      }
      else {
        __clzdi2();
      }
      uVar10 = 0xb - uVar7;
    }
    else if (0xf93fffffffffffff < uVar7) {
      param_3 = INFINITY;
      if (((ulonglong)dVar13 & 0x8000000000000000) != 0) {
        param_3 = -INFINITY;
      }
      goto LAB_0047a700;
    }
    if ((int)(uVar10 + 0x35) == 0) {
      param_3 = (double)((longlong)dVar13 << 0x35 | (ulonglong)dVar13 & 0x8000000000000000);
    }
    else if ((int)uVar10 < 1) {
      param_3 = (double)((longlong)dVar13 << (1U - (char)uVar10 & 0x3f) & 0xfffffffffffffU |
                         uVar10 + 0x35 << 0x34 | (ulonglong)dVar13 & 0x8000000000000000);
    }
    else {
      param_3 = (double)((longlong)dVar13 + 0x350000000000000);
    }
  }
LAB_0047a700:
  if ((uVar11 & 0xffff) == 0) {
    param_4 = (uint *)0x1;
  }
  else {
    uVar10 = 0;
    do {
      *(undefined4 *)((longlong)param_4 + uVar10) = 0;
      uVar10 = uVar10 + 4;
    } while (uVar8 != uVar10);
  }
  uVar10 = (uVar2 & 4) + 0x3c >> 3;
  pbVar12 = (byte *)((longlong)param_4 + (uVar8 - (((uVar2 & 0x7fffffff) >> 3) + uVar10)));
  puVar6 = (uint *)(pbVar12 + uVar10);
  sVar5 = (sbyte)(uVar2 & 7);
  uVar8 = (ulonglong)*(byte *)((longlong)puVar6 + -1) & ~(-1L << sVar5);
  uVar11 = (longlong)param_3 << sVar5;
  uVar10 = uVar11 & 0xffffffffffffff | uVar8;
  if ((int)uVar2 * 0x20000000 >> 0x1d < 0) {
    bVar14 = (char)lVar3 - 0x30U & 7;
    *pbVar12 = *pbVar12 & (byte)(-1L << bVar14) |
               (byte)((ulonglong)(longlong)param_3 >> (0x35 - bVar14 & 0x3f));
  }
  else if ((int)(uVar2 & 7) != 3) {
    uVar10 = ((ulonglong)*pbVar12 & -2L << ((byte)uVar2 & 7 | 4)) << 0x30 |
             uVar11 & 0xffffffffffffff | uVar8;
  }
  *(byte *)((longlong)puVar6 + -7) = (byte)(uVar10 >> 0x30);
  *(byte *)((longlong)puVar6 + -6) = (byte)(uVar10 >> 0x28);
  *(byte *)((longlong)puVar6 + -5) = (byte)(uVar10 >> 0x20);
  *(byte *)(puVar6 + -1) = (byte)(uVar10 >> 0x18);
  *(byte *)((longlong)puVar6 + -3) = (byte)(uVar10 >> 0x10);
  *(byte *)((longlong)puVar6 + -2) = (byte)(uVar10 >> 8);
  *(byte *)((longlong)puVar6 + -1) = (byte)uVar10;
  return puVar6;
}

