
undefined1 __cdecl __fixdfei(uchar *param_1,uint param_2,double param_3)

{
  short sVar1;
  double dVar2;
  uint uVar3;
  byte bVar4;
  ushort uVar5;
  char cVar8;
  byte bVar9;
  uint uVar6;
  int *piVar7;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uchar *puVar16;
  undefined4 in_stack_ffffff70;
  undefined4 in_stack_ffffff74;
  int in_stack_ffffff78;
  undefined4 in_stack_ffffff7c;
  uint local_6c;
  uint local_58;
  uint uStack_54;
  uint local_50;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  uint local_34;
  undefined4 local_30;
  undefined4 local_2c;
  uint local_28;
  
  if (param_2 == 0) {
    uVar14 = 1;
  }
  else {
    uVar5 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar5 != 0) {
      for (; uVar5 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar4 = 0x1f;
    if (uVar5 != 0) {
      bVar4 = (byte)sVar1;
    }
    uVar13 = 1 << (0x10 - (bVar4 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar14 = 8;
    if (uVar13 < 8) {
      uVar14 = uVar13;
    }
  }
  local_6c = ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0)) - 1) +
             uVar14;
  uVar14 = -uVar14 & local_6c & 0xffff;
  uVar13 = uVar14 >> 2;
  uVar3 = SUB84(param_3,0);
  uVar12 = (uint)((ulonglong)param_3 >> 0x20);
  switch(uVar13) {
  case 0:
    break;
  case 1:
    local_6c = (uint)param_3;
    *(uint *)param_1 = local_6c;
    break;
  case 2:
    local_50 = (uint)(longlong)ROUND(param_3);
    *(longlong *)param_1 = (longlong)ROUND(param_3);
    local_6c = local_50;
    break;
  case 3:
    __fixdfti((ulong128 *)&local_30,(double)CONCAT44(in_stack_ffffff7c,uVar12));
    *(undefined4 *)param_1 = local_30;
    *(undefined4 *)(param_1 + 4) = local_2c;
    *(uint *)(param_1 + 8) = local_28;
    local_6c = local_28;
    break;
  case 4:
    __fixdfti((ulong128 *)&local_40,(double)CONCAT44(in_stack_ffffff7c,uVar12));
    *(undefined4 *)param_1 = local_40;
    *(undefined4 *)(param_1 + 4) = local_3c;
    *(undefined4 *)(param_1 + 8) = local_38;
    *(uint *)(param_1 + 0xc) = local_34;
    local_6c = local_34;
    break;
  default:
    if ((~(uVar12 >> 0x14) & 0x7ff) == 0) {
LAB_0043116f:
      iVar11 = 0;
      dVar2 = param_3;
    }
    else {
      uVar10 = uVar12 >> 0x14 & 0x7ff;
      if (uVar10 == 0) {
        if (((ulonglong)param_3 & 0xfffff00000000) == 0 && uVar3 == 0) goto LAB_0043116f;
        uVar6 = (uint)((ulonglong)((longlong)param_3 << 0xc) >> 0x20);
        uVar15 = (uint)((longlong)param_3 << 0xc);
        uVar10 = 0x1f;
        if (uVar15 != 0) {
          for (; uVar15 >> uVar10 == 0; uVar10 = uVar10 - 1) {
          }
        }
        uVar15 = 0x1f;
        if (uVar6 != 0) {
          for (; uVar6 >> uVar15 == 0; uVar15 = uVar15 - 1) {
          }
        }
        uVar10 = uVar10 ^ 0x1f | 0x20;
        if (uVar6 != 0) {
          uVar10 = uVar15 ^ 0x1f;
        }
        bVar4 = (byte)uVar10 + 1;
        uVar15 = uVar3 << (bVar4 & 0x1f);
        uVar6 = uVar15;
        uVar3 = uVar12 << (bVar4 & 0x1f) | uVar3 >> 0x20 - (bVar4 & 0x1f);
        if ((bVar4 & 0x20) != 0) {
          uVar6 = 0;
          uVar3 = uVar15;
        }
        uVar3 = uVar3 & 0xfffff;
        if (0x32 < (byte)uVar10) {
          uVar6 = 0;
          uVar3 = 0;
        }
        iVar11 = -0x3fe - uVar10;
        dVar2 = (double)CONCAT44((uVar12 & 0x80000000) + 0x3fe00000 + uVar3,uVar6);
      }
      else {
        iVar11 = uVar10 - 0x3fe;
        dVar2 = (double)((ulonglong)param_3 & 0x800fffffffffffff | 0x3fe0000000000000);
      }
    }
    uVar12 = iVar11 - ((iVar11 == uVar14 * 8) + 0x35);
    uVar3 = 0;
    if (0 < (int)uVar12) {
      param_3 = dVar2;
      ldexp__func_38((double)CONCAT44(in_stack_ffffff74,in_stack_ffffff70),in_stack_ffffff78);
      uVar3 = uVar12;
    }
    local_58 = (uint)(longlong)ROUND(param_3);
    uVar12 = uVar3 >> 5;
    uStack_54 = (uint)((ulonglong)(longlong)ROUND(param_3) >> 0x20);
    if (uVar12 != 0) {
      iVar11 = uVar12 * 4;
      puVar16 = param_1;
      do {
        puVar16[0] = '\0';
        puVar16[1] = '\0';
        puVar16[2] = '\0';
        puVar16[3] = '\0';
        puVar16 = puVar16 + 4;
        iVar11 = iVar11 + -4;
      } while (iVar11 != 0);
    }
    *(int *)(param_1 + uVar12 * 4) = ((int)uStack_54 >> 0x15) << ((byte)uVar3 & 0x1f);
    if (uVar13 != uVar12 + 1) {
      piVar7 = (int *)(param_1 + uVar12 * 4 + 4);
      iVar11 = uVar13 * 4 + uVar12 * -4 + -4;
      do {
        *piVar7 = (int)uStack_54 >> 0x15;
        piVar7 = piVar7 + 1;
        iVar11 = iVar11 + -4;
      } while (iVar11 != 0);
    }
    if (uVar14 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar14 = uVar3 >> 3;
    uVar13 = CONCAT31((int3)uVar3,(byte)uVar3) & 0xff07;
    bVar4 = (byte)uVar13;
    uVar3 = (uStack_54 & 0x3fffff) << bVar4 | local_58 >> 0x20 - bVar4;
    iVar11 = local_58 << bVar4;
    cVar8 = (char)(uVar13 >> 8);
    if (bVar4 < 3) {
      local_6c = uVar3 >> 0x10;
      if (bVar4 != 2) {
        local_6c = (uint)(byte)(-2 << (cVar8 + 5U & 7) & param_1[uVar14 + 6] | (byte)(uVar3 >> 0x10)
                               );
      }
    }
    else {
      bVar9 = cVar8 + 6U & 7;
      param_1[uVar14 + 7] =
           (byte)((uStack_54 & 0x3fffff) >> (0x36 - bVar9 & 0x1f)) |
           (param_1[uVar14 + 7] >> bVar9) << bVar9;
      local_6c = uVar3 >> 0x10;
    }
    param_1[uVar14] = ~(-1 << bVar4) & param_1[uVar14] | (byte)iVar11;
    param_1[uVar14 + 1] = (uchar)((uint)iVar11 >> 8);
    param_1[uVar14 + 2] = (uchar)((uint)iVar11 >> 0x10);
    param_1[uVar14 + 3] = (uchar)((uint)iVar11 >> 0x18);
    param_1[uVar14 + 4] = (uchar)uVar3;
    param_1[uVar14 + 5] = (uchar)(uVar3 >> 8);
    param_1[uVar14 + 6] = (uchar)local_6c;
  }
  return (char)local_6c;
}

