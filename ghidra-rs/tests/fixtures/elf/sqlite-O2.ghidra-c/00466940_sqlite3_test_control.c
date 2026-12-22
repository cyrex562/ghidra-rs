
/* WARNING: Removing unreachable block (ram,0x00467220) */
/* WARNING: Removing unreachable block (ram,0x00467368) */
/* WARNING: Removing unreachable block (ram,0x0046735e) */
/* WARNING: Removing unreachable block (ram,0x00467354) */
/* WARNING: Removing unreachable block (ram,0x0046730b) */
/* WARNING: Removing unreachable block (ram,0x00467140) */
/* WARNING: Removing unreachable block (ram,0x0046734a) */
/* WARNING: Removing unreachable block (ram,0x00467315) */
/* WARNING: Removing unreachable block (ram,0x00467180) */
/* WARNING: Removing unreachable block (ram,0x004672f7) */
/* WARNING: Removing unreachable block (ram,0x004671a8) */
/* WARNING: Removing unreachable block (ram,0x004671b4) */
/* WARNING: Removing unreachable block (ram,0x004671cf) */
/* WARNING: Removing unreachable block (ram,0x00467200) */
/* WARNING: Removing unreachable block (ram,0x00467190) */
/* WARNING: Removing unreachable block (ram,0x00467150) */
/* WARNING: Removing unreachable block (ram,0x00467168) */
/* WARNING: Removing unreachable block (ram,0x00467301) */
/* WARNING: Removing unreachable block (ram,0x0046722b) */
/* WARNING: Removing unreachable block (ram,0x00467210) */
/* WARNING: Heritage AFTER dead removal. Example location: s0xffffffffffffffa0 : 0x00466b58 */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

uint sqlite3_test_control
               (int param_1,code *param_2,undefined8 param_3,ulong param_4,undefined8 param_5,
               undefined8 param_6,undefined1 param_7)

{
  ushort uVar1;
  uint uVar2;
  code *pcVar3;
  code *pcVar4;
  code cVar5;
  int iVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint *puVar10;
  void *__s;
  long lVar11;
  byte *pbVar12;
  undefined8 uVar13;
  ulong uVar14;
  long lVar15;
  uint *puVar16;
  uint uVar17;
  size_t __n;
  undefined8 *puVar18;
  undefined8 *puVar19;
  long in_FS_OFFSET;
  byte bVar20;
  uint local_8c;
  undefined4 local_88;
  undefined1 *local_80;
  undefined1 *local_78;
  long local_70;
  undefined1 local_68 [8];
  code *local_60;
  uint *local_58;
  ulong local_50;
  undefined8 local_48;
  undefined8 local_40;
  
  puVar16 = local_58;
  bVar20 = 0;
  local_70 = *(long *)(in_FS_OFFSET + 0x28);
  local_80 = &param_7;
  local_88 = 8;
  local_78 = local_68;
  pcVar4 = param_2;
  puVar10 = (uint *)param_3;
  local_50 = param_4;
  local_48 = param_5;
  local_40 = param_6;
  if (0x1a < param_1 - 5U) goto switchD_004669b3_caseD_7;
  local_60._0_4_ = (uint)param_2;
  uVar2 = (uint)local_60;
  pcVar3 = local_60;
  pcVar4 = param_2;
  puVar10 = (uint *)param_3;
  uVar17 = sqlite3PendingByte;
  switch(param_1) {
  case 5:
    puVar18 = (undefined8 *)&sqlite3Prng;
    puVar19 = &sqlite3SavedPrng;
    goto LAB_004669ce;
  case 6:
    puVar18 = &sqlite3SavedPrng;
    puVar19 = (undefined8 *)&sqlite3Prng;
LAB_004669ce:
    for (lVar11 = 0x20; lVar11 != 0; lVar11 = lVar11 + -1) {
      *puVar19 = *puVar18;
      puVar18 = puVar18 + 1;
      puVar19 = puVar19 + 1;
    }
    *(undefined2 *)puVar19 = *(undefined2 *)puVar18;
    *(undefined1 *)((long)puVar19 + 2) = *(undefined1 *)((long)puVar18 + 2);
    pcVar4 = param_2;
    puVar10 = (uint *)param_3;
    break;
  case 8:
    local_88 = 0x18;
    local_60 = param_2;
    local_58 = (uint *)param_3;
    puVar10 = (uint *)sqlite3Malloc(0x200);
    if (puVar10 != (uint *)0x0) {
      puVar10[0] = 0;
      puVar10[1] = 0;
      puVar10[0x7e] = 0;
      puVar10[0x7f] = 0;
      puVar18 = (undefined8 *)((ulong)(puVar10 + 2) & 0xfffffffffffffff8);
      for (uVar14 = (ulong)(((int)puVar10 -
                            (int)(undefined8 *)((ulong)(puVar10 + 2) & 0xfffffffffffffff8)) + 0x200U
                           >> 3); uVar14 != 0; uVar14 = uVar14 - 1) {
        *puVar18 = 0;
        puVar18 = puVar18 + (ulong)bVar20 * -2 + 1;
      }
      *puVar10 = uVar2;
    }
    iVar6 = uVar2 + 0xe;
    if (-1 < (int)(uVar2 + 7)) {
      iVar6 = uVar2 + 7;
    }
    __n = (size_t)((iVar6 >> 3) + 1);
    __s = (void *)sqlite3Malloc(__n);
    if (__s == (void *)0x0) {
      iVar6 = sqlite3_initialize();
      uVar13 = 0;
      if (iVar6 == 0) {
        uVar13 = sqlite3Malloc(0x200);
      }
      sqlite3_free(uVar13);
      sqlite3_free(0);
      if (puVar10 != (uint *)0x0) {
LAB_004672ce:
        uVar7 = 0xffffffff;
LAB_00467103:
        if (puVar10[2] != 0) {
          puVar16 = puVar10 + 4;
          do {
            uVar13 = *(undefined8 *)puVar16;
            puVar16 = puVar16 + 2;
            sqlite3BitvecDestroy(uVar13);
          } while (puVar10 + 0x80 != puVar16);
        }
        sqlite3_free(puVar10);
        uVar17 = sqlite3PendingByte;
        pcVar4 = local_60;
        goto LAB_004669f2;
      }
    }
    else {
      memset(__s,0,__n);
      iVar6 = sqlite3_initialize();
      if (iVar6 == 0) {
        lVar11 = sqlite3Malloc(0x200);
        if (puVar10 != (uint *)0x0) {
          if (lVar11 == 0) goto LAB_004672bf;
          uVar17 = *puVar16;
          local_8c = 0;
          lVar15 = 0;
          iVar6 = 0;
          while (uVar17 != 0) {
            if ((int)uVar17 < 3) {
              if ((int)uVar17 < 1) goto LAB_00466f34;
LAB_00466e98:
              local_8c = puVar16[lVar15 + 2] - 1;
              puVar16[lVar15 + 2] = puVar16[lVar15 + 2] + puVar16[lVar15 + 3];
              iVar8 = 4;
            }
            else {
              if (uVar17 == 5) goto LAB_00466e98;
LAB_00466f34:
              iVar8 = sqlite3_initialize();
              if (iVar8 == 0) {
                sqlite3_randomness_part_0(4,&local_8c);
                iVar8 = 2;
              }
              else {
                iVar8 = 2;
              }
            }
            uVar7 = puVar16[lVar15 + 1] - 1;
            puVar16[lVar15 + 1] = uVar7;
            if ((int)uVar7 < 1) {
              iVar6 = iVar8 + iVar6;
            }
            local_8c = (uint)((long)(ulong)(local_8c & 0x7fffffff) % (long)(int)uVar2);
            iVar8 = local_8c + 1;
            pbVar12 = (byte *)((long)(iVar8 >> 3) + (long)__s);
            bVar20 = (byte)(1 << ((byte)iVar8 & 7));
            if ((uVar17 & 1) == 0) {
              *pbVar12 = ~bVar20 & *pbVar12;
              sqlite3BitvecClear(puVar10,iVar8,lVar11);
            }
            else {
              *pbVar12 = bVar20 | *pbVar12;
              if ((uVar17 != 5) && (iVar8 = sqlite3BitvecSet(puVar10,iVar8), iVar8 != 0)) {
                uVar17 = 0xffffffff;
                goto LAB_004670f1;
              }
            }
            lVar15 = (long)iVar6;
            uVar17 = puVar16[lVar15];
          }
          uVar17 = 1;
          iVar6 = sqlite3BitvecTestNotNull(puVar10,uVar2 + 1);
          iVar8 = sqlite3BitvecTestNotNull(puVar10,0);
          uVar7 = (*puVar10 - uVar2) + iVar8 + iVar6;
          if ((int)uVar2 < 1) {
            sqlite3_free(lVar11);
            sqlite3_free(__s);
          }
          else {
            do {
              uVar9 = sqlite3BitvecTestNotNull(puVar10,uVar17);
              if (((int)(uint)*(byte *)((long)__s + (long)((int)uVar17 >> 3)) >> ((byte)uVar17 & 7)
                  & 1U) != uVar9) goto LAB_004670f1;
              uVar17 = uVar17 + 1;
            } while ((int)uVar17 <= (int)uVar2);
            uVar17 = uVar7;
LAB_004670f1:
            uVar7 = uVar17;
            sqlite3_free(lVar11);
            sqlite3_free(__s);
          }
          goto LAB_00467103;
        }
        sqlite3_free(lVar11);
        sqlite3_free(__s);
      }
      else {
        if (puVar10 != (uint *)0x0) {
LAB_004672bf:
          sqlite3_free(0);
          sqlite3_free(__s);
          goto LAB_004672ce;
        }
        sqlite3_free(0);
        sqlite3_free(__s);
      }
    }
    uVar7 = 0xffffffff;
    uVar17 = sqlite3PendingByte;
    pcVar4 = local_60;
    goto LAB_004669f2;
  case 9:
    DAT_004d92f0 = local_60;
    pcVar4 = param_2;
    puVar10 = (uint *)param_3;
    if (local_60 != (code *)0x0) {
      local_60 = param_2;
      local_58 = (uint *)param_3;
      uVar7 = (*pcVar3)(0);
      uVar17 = sqlite3PendingByte;
      pcVar4 = local_60;
      goto LAB_004669f2;
    }
    break;
  case 10:
    sqlite3Hooks = param_2;
    DAT_004db888 = puVar16;
    pcVar4 = param_2;
    puVar10 = (uint *)param_3;
    break;
  case 0xb:
    pcVar4 = param_2;
    local_58 = (uint *)param_3;
    uVar7 = sqlite3PendingByte;
    if ((uint)local_60 != 0) {
      uVar17 = (uint)local_60;
      pcVar4 = param_2;
    }
    goto LAB_004669f2;
  case 0xc:
    local_8c = 0;
    uVar7 = 0;
    pcVar4 = param_2;
    local_58 = (uint *)param_3;
    goto LAB_004669f2;
  case 0xd:
    pcVar4 = param_2;
    local_58 = (uint *)param_3;
    uVar7 = (uint)local_60;
    goto LAB_004669f2;
  case 0xf:
    *(undefined4 *)(param_2 + 0x5c) = local_58._0_4_;
    pcVar4 = param_2;
    puVar10 = (uint *)param_3;
    break;
  case 0x11:
    *(uint *)(local_60 + 0x2c) = *(uint *)(local_60 + 0x2c) ^ 0x20;
    pcVar4 = param_2;
    puVar10 = (uint *)param_3;
    break;
  case 0x12:
    DAT_004d92f8 = (uint)local_60;
    pcVar4 = param_2;
    puVar10 = (uint *)param_3;
    break;
  case 0x13:
    DAT_004d92fc = (uint)local_60;
    pcVar4 = param_2;
    puVar10 = (uint *)param_3;
    break;
  case 0x14:
    _DAT_004d9170 = (uint)local_60;
    pcVar4 = param_2;
    puVar10 = (uint *)param_3;
    break;
  case 0x16:
    pcVar4 = param_2;
    local_58 = (uint *)param_3;
    uVar7 = 0x1e212;
    goto LAB_004669f2;
  case 0x17:
    pcVar4 = param_2;
    local_58 = (uint *)param_3;
    uVar7 = (uint)(DAT_004d92b4 == 0);
    goto LAB_004669f2;
  case 0x18:
    *(undefined4 *)(param_2 + 0xb8) = local_58._0_4_;
    pcVar4 = param_2;
    puVar10 = (uint *)param_3;
    break;
  case 0x19:
    local_60 = param_2;
    local_58 = (uint *)param_3;
    cVar5 = (code)sqlite3FindDbName(param_2,param_3);
    param_2[0xc4] = cVar5;
    cVar5 = (code)((byte)local_50 & 1);
    param_2[0xc5] = cVar5;
    param_2[0xc6] = (code)((byte)param_2[0xc6] & 0xfd | (char)cVar5 * '\x02');
    *(int *)(param_2 + 0xc0) = (int)local_48;
    pcVar4 = local_60;
    puVar10 = local_58;
    if (((local_50 & 1) == 0) && ((int)local_48 != 0)) {
      sqlite3ResetAllSchemasOfConnection(param_2);
      pcVar4 = local_60;
      puVar10 = local_58;
    }
    break;
  case 0x1b:
    uVar1 = *(ushort *)(*(long *)local_60 + 8);
    pcVar4 = param_2;
    puVar10 = (uint *)param_3;
    if ((uVar1 & 4) != 0) {
      *(ushort *)(*(long *)local_60 + 8) = uVar1 & 0xfffb | 0x20;
      pcVar4 = param_2;
      puVar10 = (uint *)param_3;
    }
    break;
  case 0x1c:
    DAT_004d9304 = (uint)local_60;
    if ((local_58 != (uint *)0x0) &&
       (DAT_004d9304 = (uint)local_60, **(uint **)(*(long *)(local_58 + 8) + 0x18) != 0)) {
      DAT_004d9304 = **(uint **)(*(long *)(local_58 + 8) + 0x18);
    }
    local_60 = param_2;
    local_58 = (uint *)param_3;
    iVar6 = sqlite3_initialize();
    pcVar4 = local_60;
    puVar10 = local_58;
    if (iVar6 == 0) {
      sqlite3Prng = 0;
    }
    break;
  case 0x1d:
    DAT_004d9169 = SUB81(param_2,0);
    pcVar4 = param_2;
    puVar10 = (uint *)param_3;
    break;
  case 0x1e:
    puVar16[0] = 0;
    puVar16[1] = 0;
    pcVar4 = param_2;
    puVar10 = (uint *)param_3;
    break;
  case 0x1f:
    if ((uint)local_60 == 2) {
      *local_58 = sqlite3WhereTrace;
      pcVar4 = param_2;
      puVar10 = (uint *)param_3;
    }
    else if ((int)(uint)local_60 < 3) {
      if ((uint)local_60 == 0) {
        *local_58 = sqlite3SelectTrace;
        pcVar4 = param_2;
        puVar10 = (uint *)param_3;
      }
      else {
        pcVar4 = param_2;
        puVar10 = (uint *)param_3;
        if ((uint)local_60 == 1) {
          sqlite3SelectTrace = *local_58;
          pcVar4 = param_2;
          puVar10 = (uint *)param_3;
        }
      }
    }
    else {
      pcVar4 = param_2;
      puVar10 = (uint *)param_3;
      if ((uint)local_60 == 3) {
        sqlite3WhereTrace = *local_58;
        pcVar4 = param_2;
        puVar10 = (uint *)param_3;
      }
    }
  }
switchD_004669b3_caseD_7:
  local_58 = puVar10;
  local_60 = pcVar4;
  uVar17 = sqlite3PendingByte;
  pcVar4 = local_60;
  uVar7 = 0;
LAB_004669f2:
  local_60 = pcVar4;
  sqlite3PendingByte = uVar17;
  if (local_70 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar7;
}

