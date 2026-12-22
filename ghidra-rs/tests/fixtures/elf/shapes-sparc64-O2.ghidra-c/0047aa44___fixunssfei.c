
/* WARNING: Removing unreachable block (ram,0x0047ac1c) */
/* WARNING: Removing unreachable block (ram,0x0047adac) */
/* WARNING: Removing unreachable block (ram,0x0047aa44) */
/* WARNING: Removing unreachable block (ram,0x0047ac78) */
/* WARNING: Removing unreachable block (ram,0x0047abf0) */
/* WARNING: Removing unreachable block (ram,0x0047aa88) */

uint * __fixunssfei(undefined8 param_1,uint param_2,float param_3,uint *param_4,ulonglong param_5)

{
  byte bVar1;
  byte bVar2;
  longlong lVar3;
  uint uVar4;
  uint *puVar5;
  int iVar6;
  ulonglong uVar7;
  float fVar8;
  ulonglong uVar9;
  byte *pbVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  longlong lVar13;
  byte bVar14;
  
  uVar7 = param_5;
  if (param_5 == 0) {
    puVar5 = param_4;
    uVar9 = 1;
  }
  else {
    lVar3 = ((param_5 + 7 & 0x1fff8) >> 3) - 1;
    puVar5 = (uint *)0x10;
    if ((int)lVar3 != 0) {
      puVar5 = (uint *)(lVar3 << 0x30);
      __clzdi2();
    }
    uVar11 = 1L << (0x10U - (char)puVar5 & 0x1f) & 0xffffffff0001ffff;
    uVar9 = 0x10;
    if ((uint)uVar11 < 0x10) {
      uVar9 = uVar11;
    }
  }
  uVar11 = (((param_5 & 0xfff8) >> 3) + (ulonglong)((param_5 & 7) != 0) + uVar9) - 1 & -uVar9;
  uVar9 = uVar11 & 0xffff;
  uVar12 = uVar9 >> 2;
  if (uVar12 < 2) {
    if (uVar12 == 0) {
      return param_4;
    }
    if (uVar12 == 1) {
      uVar4 = (int)(param_3 - 2.1474836e+09) ^ 0x80000000;
      if ((char)((param_3 < 2.1474836e+09) + (2.1474836e+09 < param_3) * '\x02' +
                NAN(param_3) * '\x03') == '\x01') {
        uVar4 = (int)param_3;
      }
      *param_4 = uVar4;
      return param_4;
    }
  }
  else {
    if (uVar12 == 4) {
      __fixunssfti(param_3);
      *param_4 = (uint)((ulonglong)puVar5 >> 0x20);
      param_4[1] = (uint)puVar5;
      param_4[2] = (uint)(uVar7 >> 0x20);
      param_4[3] = (uint)uVar7;
      return param_4;
    }
    if (uVar12 == 3) {
      __fixunssfti(param_3);
      *param_4 = (uint)puVar5;
      param_4[1] = (uint)(uVar7 >> 0x20);
      param_4[2] = (uint)uVar7;
      return param_4;
    }
    if (uVar12 == 2) {
      uVar4 = (int)(param_3 - 9.223372e+18) ^ 0x80000000;
      if ((char)((param_3 < 9.223372e+18) + (9.223372e+18 < param_3) * '\x02' +
                NAN(param_3) * '\x03') == '\x01') {
        uVar4 = (int)param_3;
      }
      *param_4 = uVar4;
      param_4[1] = param_2;
      return param_4;
    }
  }
  uVar7 = (ulonglong)(uint)param_3;
  uVar12 = (ulonglong)((uint)param_3 >> 0x17) & 0xff;
  iVar6 = (int)uVar12;
  if (iVar6 == 0xff) {
LAB_0047acc4:
    lVar3 = 0;
  }
  else if (iVar6 == 0) {
    if (((uint)param_3 & 0x7fffff) == 0) goto LAB_0047acc4;
    lVar3 = 0;
    __clzdi2();
    uVar12 = 0;
    if (((uint)lVar3 & 0x1f) < 0x16) {
      uVar12 = uVar7 << ((char)lVar3 + 1U & 0x1f) & 0xffffffff007fffff;
    }
    uVar7 = uVar7 & 0x80000000 | uVar12 | 0x3f000000;
    lVar3 = -0x7e - lVar3;
  }
  else {
    uVar7 = uVar7 & 0xffffffff807fffff | 0x3f000000;
    lVar3 = uVar12 - 0x7e;
  }
  fVar8 = (float)uVar7;
  lVar13 = 0x18;
  if (0x18 < (int)lVar3) {
    lVar13 = lVar3;
  }
  if (((0x18 < (int)lVar3) && (param_3 = fVar8, (char)(NAN(fVar8) * '\x03') != '\x03')) &&
     ((uint)ABS(fVar8) < 0x7f800000)) {
    uVar12 = uVar7 * 2;
    uVar4 = (uint)(uVar12 >> 0x18) & 0xff;
    if ((uVar12 & 0xff000000) == 0) {
      if ((uint)uVar12 == 0) {
        iVar6 = 0x20;
      }
      else {
        iVar6 = 0;
        __clzdi2();
      }
      uVar4 = 8 - iVar6;
    }
    else if (0xe6ffffff < (uint)uVar12) {
      param_3 = INFINITY;
      if ((uVar7 & 0x80000000) != 0) {
        param_3 = -INFINITY;
      }
      goto LAB_0047ae30;
    }
    if (uVar4 + 0x18 == 0) {
      param_3 = (float)((uint)(uVar7 << 0x18) | (uint)fVar8 & 0x80000000);
    }
    else if ((int)uVar4 < 1) {
      param_3 = (float)((uint)(uVar7 << (1U - (char)uVar4 & 0x1f)) & 0x7fffff |
                        (uVar4 + 0x18) * 0x800000 | (uint)fVar8 & 0x80000000);
    }
    else {
      param_3 = (float)((int)fVar8 + 0xc000000);
    }
  }
LAB_0047ae30:
  if ((uVar11 & 0xffff) == 0) {
    param_4 = (uint *)0x1;
  }
  else {
    uVar7 = 0;
    do {
      *(undefined4 *)((longlong)param_4 + uVar7) = 0;
      uVar7 = uVar7 + 4;
    } while (uVar9 != uVar7);
  }
  uVar11 = lVar13 + 0x7fffffe8U & 7;
  uVar7 = uVar11 + 0x1f >> 3;
  pbVar10 = (byte *)((longlong)param_4 +
                    (uVar9 - (((lVar13 + 0x7fffffe8U & 0x7fffffff) >> 3) + uVar7)));
  puVar5 = (uint *)(pbVar10 + uVar7);
  bVar1 = *(byte *)((longlong)puVar5 + -1);
  bVar14 = (byte)lVar13 & 7;
  bVar2 = (byte)(-1L << bVar14);
  if (uVar11 != 0) {
    *pbVar10 = *pbVar10 & bVar2 | (byte)((uint)(int)param_3 >> (0x18 - bVar14 & 0x1f));
  }
  lVar3 = (ulonglong)(uint)(int)param_3 << bVar14;
  *(byte *)((longlong)puVar5 + -3) = (byte)((ulonglong)lVar3 >> 0x10);
  *(byte *)((longlong)puVar5 + -2) = (byte)((ulonglong)lVar3 >> 8);
  *(byte *)((longlong)puVar5 + -1) = (byte)lVar3 | bVar1 & ~bVar2;
  return puVar5;
}

