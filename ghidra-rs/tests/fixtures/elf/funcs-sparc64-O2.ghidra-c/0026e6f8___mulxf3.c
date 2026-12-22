
/* WARNING: Removing unreachable block (ram,0x0026eb44) */
/* WARNING: Removing unreachable block (ram,0x0026e6f8) */
/* WARNING: Removing unreachable block (ram,0x0026eae8) */

undefined8 *
__mulxf3(ulonglong local_res7ef,undefined8 *param_2,ulonglong param_3,ulonglong param_4)

{
  ushort uVar1;
  int iVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  byte bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  longlong lVar8;
  ulonglong uVar9;
  undefined8 *puVar10;
  undefined8 uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  longlong lVar14;
  byte bVar15;
  ushort uVar16;
  bool bVar17;
  ushort local_res7f7;
  ulonglong in_stack_000008c7;
  undefined1 uStack00000000000008d3;
  
  local_res7f7 = (ushort)param_4;
  uVar1 = *(ushort *)((ulonglong)&uStack00000000000008d3 | 2);
  uVar7 = (ulonglong)uVar1 & 0x7fff;
  uVar16 = uVar1 ^ local_res7f7;
  if ((((int)(param_4 & 0x7fff) - 0x7fffU & 0xffff) < 0x8002) ||
     (((int)uVar7 - 0x7fffU & 0xffff) < 0x8002)) {
    uVar3 = param_4 & 0x7fff;
    bVar17 = uVar3 < 0x7fff;
    if (uVar3 == 0x7fff) {
      bVar17 = param_3 < 0x8000000000000001;
    }
    if (bVar17) {
      bVar17 = uVar7 < 0x7fff;
      if (uVar7 == 0x7fff) {
        bVar17 = in_stack_000008c7 < 0x8000000000000001;
      }
      if (!bVar17) {
        local_res7ef = in_stack_000008c7 | 0x4000000000000000;
        puVar10 = &local_res7ef;
        local_res7f7 = uVar1;
        goto LAB_0026ea88;
      }
      if (param_3 == 0x8000000000000000 && uVar3 == 0x7fff) {
        if (in_stack_000008c7 == 0 && (uVar1 & 0x7fff) == 0) {
LAB_0026e988:
          puVar10 = &_L__anon_973092512;
          goto LAB_0026ea88;
        }
      }
      else {
        if (in_stack_000008c7 != 0x8000000000000000 || uVar7 != 0x7fff) {
          if ((param_3 != 0 || uVar3 != 0) && (in_stack_000008c7 != 0 || (uVar1 & 0x7fff) != 0)) {
            bVar17 = uVar3 == 0;
            if (uVar3 == 1) {
              bVar17 = param_3 < 0x8000000000000000;
            }
            if (bVar17) {
              if (param_3 == 0) {
                uVar3 = 0x40;
              }
              else {
                uVar3 = param_3;
                __clzdi2();
              }
              param_3 = param_3 << ((byte)uVar3 & 0x3f);
              lVar8 = 1 - uVar3;
            }
            else {
              lVar8 = 0;
            }
            bVar17 = (uVar1 & 0x7fff) == 0;
            if (uVar7 == 1) {
              bVar17 = in_stack_000008c7 < 0x8000000000000000;
            }
            if (bVar17) {
              if (in_stack_000008c7 == 0) {
                uVar3 = 0x40;
              }
              else {
                uVar3 = in_stack_000008c7;
                __clzdi2();
              }
              in_stack_000008c7 = in_stack_000008c7 << ((byte)uVar3 & 0x3f);
              lVar8 = (lVar8 - uVar3) + 1;
            }
            goto LAB_0026e780;
          }
          goto LAB_0026e920;
        }
        if (param_3 == 0 && uVar3 == 0) goto LAB_0026e988;
      }
      local_res7ef = 0x8000000000000000;
      puVar10 = &local_res7ef;
      local_res7f7 = uVar16 | 0x7fff;
      goto LAB_0026ea88;
    }
    local_res7ef = param_3 | 0x4000000000000000;
LAB_0026e890:
  }
  else {
    lVar8 = 0;
LAB_0026e780:
    uVar3 = (param_3 & 0xffffffff) * (in_stack_000008c7 & 0xffffffff);
    uVar13 = in_stack_000008c7 >> 0x20 | 0x80000000;
    uVar12 = uVar13 * (param_3 & 0xffffffff);
    uVar9 = param_3 >> 0x20 | 0x80000000;
    uVar6 = uVar9 * (in_stack_000008c7 & 0xffffffff);
    uVar4 = (uVar3 >> 0x20) + (uVar12 & 0xffffffff) + (uVar6 & 0xffffffff);
    uVar3 = uVar4 << 0x20 | uVar3 & 0xffffffff;
    uVar6 = (uVar12 >> 0x20) + uVar9 * uVar13 + (uVar6 >> 0x20) + (uVar4 >> 0x20);
    lVar8 = uVar7 + (param_4 & 0x7fff) + lVar8;
    lVar14 = lVar8 + 0xffffc001;
    if ((longlong)uVar6 < 0) {
      lVar14 = lVar8 + 0xffffc002;
      iVar2 = (int)lVar14;
    }
    else {
      uVar6 = uVar6 * 2 | (uVar4 & 0xffffffff) >> 0x1f;
      iVar2 = (int)lVar14;
      uVar3 = uVar3 << 1;
    }
    if (0x7ffe < iVar2) {
      local_res7f7 = uVar16 | 0x7fff;
      local_res7ef = 0x8000000000000000;
      goto LAB_0026e890;
    }
    if ((int)lVar14 < 1) {
      if ((uint)(1 - lVar14) < 0x40) {
        bVar15 = (char)lVar14 - 1U & 0x3f;
        bVar5 = (byte)(1 - lVar14);
        uVar3 = uVar6 << bVar15 | uVar3 >> (bVar5 & 0x3f) | (ulonglong)(uVar3 << bVar15 != 0);
        uVar6 = uVar6 >> (bVar5 & 0x3f) | 0x8000000000000000;
        lVar14 = 0;
        goto LAB_0026e9dc;
      }
LAB_0026e920:
      local_res7f7 = uVar16 & 0x8000;
      local_res7ef = 0;
    }
    else {
LAB_0026e9dc:
      uVar7 = uVar6 + (0x8000000000000000 < uVar3);
      uVar3 = uVar3 == 0x8000000000000000 & uVar7;
      uVar4 = uVar3 + uVar7;
      uVar7 = lVar14 + (ulonglong)(uVar7 < uVar6) + (ulonglong)(uVar4 < uVar3);
      local_res7f7 = (ushort)uVar7;
      local_res7ef = uVar4 | 0x8000000000000000;
      if ((uVar7 & 0xffff) == 0) {
        local_res7f7 = 0;
        local_res7ef = uVar4 & 0x7fffffffffffffff;
      }
      local_res7f7 = local_res7f7 | uVar16 & 0x8000;
    }
  }
  puVar10 = &local_res7ef;
LAB_0026ea88:
  uVar11 = *puVar10;
  *(undefined2 *)(param_2 + 1) = *(undefined2 *)(puVar10 + 1);
  *param_2 = uVar11;
  return param_2;
}

