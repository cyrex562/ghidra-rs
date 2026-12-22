
/* WARNING: Removing unreachable block (ram,0x0047b20c) */
/* WARNING: Removing unreachable block (ram,0x0047b268) */
/* WARNING: Removing unreachable block (ram,0x0047b29c) */
/* WARNING: Removing unreachable block (ram,0x0047b338) */
/* WARNING: Removing unreachable block (ram,0x0047b0ac) */
/* WARNING: Removing unreachable block (ram,0x0047b18c) */
/* WARNING: Removing unreachable block (ram,0x0047b290) */
/* WARNING: Removing unreachable block (ram,0x0047b25c) */
/* WARNING: Removing unreachable block (ram,0x0047b0ec) */

uint * __fixunshfei(undefined8 param_1,uint param_2,uint *param_3,ulonglong param_4,
                   ulonglong param_5)

{
  byte bVar1;
  longlong lVar2;
  uint uVar3;
  char cVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  float fVar10;
  
  fVar10 = (float)((ulonglong)param_1 >> 0x20);
  uVar6 = param_4;
  if (param_4 == 0) {
    uVar5 = 1;
  }
  else {
    cVar4 = '\x10';
    if ((int)((param_4 + 7 & 0x1fff8) >> 3) != 1) {
      cVar4 = '\0';
      __clzdi2();
    }
    uVar8 = 1L << (0x10U - cVar4 & 0x1f) & 0xffffffff0001ffff;
    uVar5 = 0x10;
    if ((uint)uVar8 < 0x10) {
      uVar5 = uVar8;
    }
  }
  uVar8 = (((param_4 & 0xfff8) >> 3) + (ulonglong)((param_4 & 7) != 0) + uVar5) - 1 & -uVar5;
  uVar5 = uVar8 & 0xffff;
  uVar9 = uVar5 >> 2;
  uVar3 = (uint)param_5;
  if (uVar9 < 2) {
    if (uVar9 == 0) {
      return param_3;
    }
    if (uVar9 == 1) {
      __gnu_h2f_ieee(param_5 & 0xffffffff);
      uVar3 = (int)(fVar10 - 2.1474836e+09) ^ 0x80000000;
      if ((char)((fVar10 < 2.1474836e+09) + (2.1474836e+09 < fVar10) * '\x02' + NAN(fVar10) * '\x03'
                ) == '\x01') {
        uVar3 = (int)fVar10;
      }
      *param_3 = uVar3;
      return param_3;
    }
  }
  else {
    if (uVar9 == 4) {
      param_5 = param_5 & 0xffffffff;
      __gnu_h2f_ieee();
      __fixunssfti(fVar10);
      *param_3 = (uint)(param_5 >> 0x20);
      param_3[1] = (uint)param_5;
      param_3[2] = (uint)(uVar6 >> 0x20);
      param_3[3] = (uint)uVar6;
      return param_3;
    }
    if (uVar9 == 3) {
      __gnu_h2f_ieee();
      __fixunssfti(fVar10);
      *param_3 = uVar3;
      param_3[1] = (uint)(uVar6 >> 0x20);
      param_3[2] = (uint)uVar6;
      return param_3;
    }
    if (uVar9 == 2) {
      __gnu_h2f_ieee(param_5 & 0xffffffff);
      uVar3 = (int)(fVar10 - 9.223372e+18) ^ 0x80000000;
      if ((char)((fVar10 < 9.223372e+18) + (9.223372e+18 < fVar10) * '\x02' + NAN(fVar10) * '\x03')
          == '\x01') {
        uVar3 = (int)fVar10;
      }
      *param_3 = uVar3;
      param_3[1] = param_2;
      return param_3;
    }
  }
  uVar6 = (param_5 & 0xffffffff) >> 10;
  if (((int)uVar6 - 1U & 0x1f) < 0x1e) {
    uVar6 = uVar6 & 0x1f;
    uVar7 = (uint)uVar6;
    uVar9 = 0x19;
    if (0x19 < uVar7) {
      uVar9 = uVar6;
    }
    uVar9 = uVar9 + 999;
    if (0x19 < uVar7) {
      uVar6 = param_5 & 0xffffffff000083ff;
      param_5 = uVar6 | 0x3800;
      if ((uVar3 & 0x3ff | 0x3800) < 0x7c00) {
        param_5 = uVar6 | 0x6400;
      }
    }
  }
  else {
    uVar9 = 0;
  }
  __gnu_h2f_ieee(param_5 & 0xffffffff);
  if ((uVar8 & 0xffff) == 0) {
    param_3 = (uint *)0x1;
  }
  else {
    uVar6 = 0;
    do {
      *(undefined4 *)((longlong)param_3 + uVar6) = 0;
      uVar6 = uVar6 + 4;
    } while (uVar5 != uVar6);
  }
  uVar3 = (uint)uVar9 & 7;
  lVar2 = uVar5 - ((uVar9 & 6) + 0x12 >> 3);
  bVar1 = (byte)uVar9;
  uVar6 = (ulonglong)(uint)(int)fVar10 << (bVar1 & 0x1f) |
          (ulonglong)*(byte *)((longlong)param_3 + (uVar5 - 1)) & ~(-1L << (bVar1 & 0x1f));
  if (uVar3 < 6) {
    if (uVar3 != 5) {
      uVar6 = ((ulonglong)*(byte *)((longlong)param_3 + lVar2) & -2L << (bVar1 + 2 & 7)) << 8 |
              uVar6;
    }
  }
  else {
    *(byte *)((longlong)param_3 + lVar2) =
         *(byte *)((longlong)param_3 + lVar2) & 0xfe | (byte)((uint)(int)fVar10 >> 10);
  }
  *(char *)((longlong)param_3 + (uVar5 - 2)) = (char)((uVar6 & 0xffffffff) >> 8);
  *(char *)((longlong)param_3 + (uVar5 - 1)) = (char)uVar6;
  return (uint *)((uVar6 & 0xffffffff) >> 8);
}

