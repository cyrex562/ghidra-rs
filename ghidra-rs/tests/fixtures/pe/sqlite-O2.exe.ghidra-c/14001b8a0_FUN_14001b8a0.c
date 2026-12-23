
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

uint FUN_14001b8a0(undefined4 param_1,undefined *param_2,undefined1 (*param_3) [16],
                  ulonglong param_4,int param_5,undefined1 param_6)

{
  byte *pbVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  undefined8 uVar6;
  uint *puVar7;
  undefined1 (*pauVar8) [16];
  undefined8 *puVar9;
  ulonglong uVar10;
  uint uVar11;
  uint uVar12;
  undefined1 (*pauVar13) [16];
  undefined1 uVar14;
  uint uVar15;
  undefined8 *puVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  longlong lVar19;
  uint *puVar20;
  undefined1 (*pauVar21) [16];
  byte bVar22;
  uint uVar23;
  undefined1 (*pauVar24) [16];
  longlong *plVar25;
  ulonglong uVar26;
  bool bVar27;
  undefined *local_res10;
  undefined1 (*local_res18) [16];
  ulonglong local_res20;
  uint local_4c;
  undefined1 (**local_48) [16];
  
  local_48 = (undefined1 (**) [16])&local_res10;
  local_res10._0_4_ = (uint)param_2;
  uVar3 = (uint)local_res10;
  local_res18._0_4_ = SUB84(param_3,0);
  local_res10 = param_2;
  local_res18 = param_3;
  local_res20 = param_4;
  switch(param_1) {
  case 5:
    puVar9 = (undefined8 *)&DAT_14011eb80;
    puVar16 = (undefined8 *)&DAT_14011e848;
    break;
  case 6:
    puVar9 = (undefined8 *)&DAT_14011e848;
    puVar16 = (undefined8 *)&DAT_14011eb80;
    break;
  default:
    return 0;
  case 8:
    uVar10 = (ulonglong)param_2 & 0xffffffff;
    local_48 = (undefined1 (**) [16])&local_res20;
    pauVar24 = param_3;
    puVar7 = (uint *)FUN_140002c10(0x200);
    if (puVar7 != (uint *)0x0) {
      pauVar24 = (undefined1 (*) [16])0x1fc;
      param_2 = (undefined *)0x0;
      FUN_1400d1de0((undefined1 (*) [16])(puVar7 + 1),0,0x1fc);
      *puVar7 = uVar3;
    }
    iVar5 = uVar3 + 0xe;
    if (-1 < (int)(uVar3 + 7)) {
      iVar5 = uVar3 + 7;
    }
    pauVar21 = (undefined1 (*) [16])(longlong)((iVar5 >> 3) + 1);
    pauVar13 = pauVar21;
    pauVar8 = (undefined1 (*) [16])FUN_140002c10((longlong)pauVar21);
    if (pauVar8 != (undefined1 (*) [16])0x0) {
      param_2 = (undefined *)0x0;
      pauVar13 = pauVar8;
      FUN_1400d1de0(pauVar8,0,(ulonglong)pauVar21);
      pauVar24 = pauVar21;
    }
    uVar6 = FUN_1400020d0(pauVar13,param_2,(longlong *)pauVar24,param_4);
    uVar12 = 0xffffffff;
    if ((int)uVar6 != 0) goto LAB_14001c16b;
    puVar9 = (undefined8 *)FUN_140002c10(0x200);
    uVar12 = 0xffffffff;
    if (!((puVar9 == (undefined8 *)0x0 || puVar7 == (uint *)0x0) ||
         pauVar8 == (undefined1 (*) [16])0x0)) {
      local_4c = 0;
      uVar26 = 0;
LAB_14001bd80:
      do {
        uVar12 = *(uint *)(*param_3 + uVar26 * 4);
        if ((uVar12 - 1 < 2) || (uVar12 == 5)) {
          local_4c = *(int *)(*param_3 + uVar26 * 4 + 8) - 1;
          *(int *)(*param_3 + uVar26 * 4 + 8) =
               *(int *)(*param_3 + uVar26 * 4 + 8) + *(int *)(*param_3 + uVar26 * 4 + 0xc);
          iVar5 = 4;
        }
        else {
          if (uVar12 == 0) {
            uVar4 = *puVar7;
            uVar12 = 0;
            if (uVar4 <= uVar3) goto LAB_14001c047;
            puVar20 = puVar7;
            goto LAB_14001bfaa;
          }
          FUN_140006080(4,(longlong)&local_4c,(longlong *)pauVar24,param_4);
          iVar5 = 2;
        }
        if (1 < *(int *)(*param_3 + uVar26 * 4 + 4)) {
          iVar5 = 0;
        }
        *(int *)(*param_3 + uVar26 * 4 + 4) = *(int *)(*param_3 + uVar26 * 4 + 4) + -1;
        uVar26 = (ulonglong)(uint)(iVar5 + (int)uVar26);
        uVar18 = (longlong)(ulonglong)(local_4c & 0x7fffffff) % (longlong)(int)uVar3;
        uVar17 = uVar18 & 0xffffffff;
        local_4c = (uint)uVar18;
        uVar4 = local_4c + 1;
        uVar23 = 1 << ((byte)uVar4 & 7);
        pauVar24 = (undefined1 (*) [16])(ulonglong)uVar23;
        uVar11 = uVar4 >> 3;
        if ((uVar12 & 1) == 0) {
          bVar22 = ~(byte)uVar23;
          pauVar24 = (undefined1 (*) [16])(ulonglong)CONCAT31((int3)(uVar23 >> 8),bVar22);
          bVar22 = (*pauVar8)[uVar11] & bVar22;
          param_4 = (ulonglong)bVar22;
          (*pauVar8)[uVar11] = bVar22;
          puVar20 = puVar7;
          do {
            uVar12 = puVar20[2];
            if (uVar12 == 0) {
              if (*puVar20 < 0xf81) {
                pbVar1 = (byte *)((longlong)puVar20 + (uVar17 >> 3) + 0x10);
                *pbVar1 = *pbVar1 & ~(byte)(1 << ((byte)uVar17 & 7));
              }
              else {
                pauVar13 = (undefined1 (*) [16])(puVar20 + 4);
                FUN_1400d2d90(puVar9,(undefined8 *)pauVar13,0x1f0);
                lVar19 = 0;
                pauVar24 = (undefined1 (*) [16])0x1f0;
                FUN_1400d1de0(pauVar13,0,0x1f0);
                puVar20[1] = 0;
                uVar12 = 0;
                do {
                  iVar5 = *(int *)((longlong)puVar9 + lVar19 * 4);
                  if ((iVar5 != 0) && (iVar5 != (int)uVar17 + 1)) {
                    uVar18 = (ulonglong)((iVar5 - 1U) % 0x7c);
                    uVar12 = uVar12 + 1;
                    puVar20[1] = uVar12;
                    uVar4 = puVar20[uVar18 + 4];
                    while (uVar4 != 0) {
                      uVar4 = (int)uVar18 + 1;
                      uVar18 = (ulonglong)uVar4;
                      if (0x7b < uVar4) {
                        uVar18 = 0;
                      }
                      uVar4 = *(uint *)(*pauVar13 + uVar18 * 4);
                    }
                    uVar4 = *(uint *)((longlong)puVar9 + lVar19 * 4);
                    pauVar24 = (undefined1 (*) [16])(ulonglong)uVar4;
                    *(uint *)(*pauVar13 + uVar18 * 4) = uVar4;
                  }
                  lVar19 = lVar19 + 1;
                } while (lVar19 != 0x7c);
              }
              break;
            }
            uVar18 = uVar17 / uVar12;
            uVar17 = uVar17 % (ulonglong)uVar12;
            puVar20 = *(uint **)(puVar20 + uVar18 * 2 + 4);
          } while (puVar20 != (uint *)0x0);
          goto LAB_14001bd80;
        }
        bVar22 = (*pauVar8)[uVar11] | (byte)uVar23;
        param_4 = (ulonglong)bVar22;
        (*pauVar8)[uVar11] = bVar22;
      } while ((uVar12 == 5) || (uVar12 = FUN_140023c70(puVar7,uVar4), uVar12 == 0));
      uVar12 = 0xffffffff;
    }
    goto LAB_14001c136;
  case 9:
    local_48 = &local_res18;
    if (param_2 == (undefined *)0x0) {
      DAT_14011cbb8 = (code *)param_2;
      return 0;
    }
    DAT_14011cbb8 = (code *)param_2;
    uVar3 = (*(code *)param_2)(0);
    return uVar3;
  case 10:
    DAT_14011ea70 = (code *)param_2;
    DAT_14011ea78 = param_3;
    return 0;
  case 0xb:
    if ((uint)local_res10 == 0) {
      return DAT_14011ca20;
    }
    uVar3 = DAT_14011ca20;
    DAT_14011ca20 = (uint)local_res10;
    return uVar3;
  case 0xc:
    return 0;
  case 0xd:
    return (uint)local_res10;
  case 0xf:
    *(undefined4 *)(param_2 + 0x5c) = local_res18._0_4_;
    return 0;
  case 0x11:
    *(uint *)(param_2 + 0x2c) = *(uint *)(param_2 + 0x2c) ^ 0x20;
    return 0;
  case 0x12:
    DAT_14011cbc0 = (uint)local_res10;
    return 0;
  case 0x13:
    _DAT_14011cbc4 = (uint)local_res10;
    return 0;
  case 0x14:
    _DAT_14011ca38 = (uint)local_res10;
    return 0;
  case 0x16:
    return 0x1e212;
  case 0x17:
    return (uint)(DAT_14011cb7c == 0);
  case 0x18:
    *(undefined4 *)(param_2 + 0xb8) = local_res18._0_4_;
    return 0;
  case 0x19:
    uVar14 = 0xff;
    if (param_3 != (undefined1 (*) [16])0x0) {
      uVar3 = *(int *)(param_2 + 0x28) - 1;
      if (*(int *)(param_2 + 0x28) < 1) {
LAB_14001bd16:
        uVar14 = (undefined1)uVar3;
      }
      else {
        plVar25 = (longlong *)((ulonglong)uVar3 * 0x20 + *(longlong *)(param_2 + 0x20));
        do {
          if (*plVar25 != 0) {
            lVar19 = 0;
            do {
              bVar22 = *(byte *)(*plVar25 + lVar19);
              if (bVar22 == (*param_3)[lVar19]) {
                if ((ulonglong)bVar22 == 0) goto LAB_14001bd16;
              }
              else if ((&DAT_1400fd2b0)[bVar22] != (&DAT_1400fd2b0)[(byte)(*param_3)[lVar19]])
              break;
              lVar19 = lVar19 + 1;
            } while( true );
          }
          if (uVar3 == 0) {
            lVar19 = 0;
            do {
              bVar22 = (&DAT_1400ff83a)[lVar19];
              if (bVar22 == (*param_3)[lVar19]) {
                if ((ulonglong)bVar22 == 0) {
                  uVar14 = 0;
                  goto LAB_14001bf3d;
                }
              }
              else if ((&DAT_1400fd2b0)[bVar22] != (&DAT_1400fd2b0)[(byte)(*param_3)[lVar19]])
              break;
              lVar19 = lVar19 + 1;
            } while( true );
          }
          plVar25 = plVar25 + -4;
          bVar27 = 0 < (int)uVar3;
          uVar3 = uVar3 - 1;
        } while (bVar27);
      }
    }
LAB_14001bf3d:
    param_2[0xc4] = uVar14;
    local_res20._0_4_ = (uint)param_4;
    *(uint *)(param_2 + 200) = (*(uint *)(param_2 + 200) & 0xfffffffd) + ((uint)local_res20 & 1) * 2
    ;
    param_2[0xc5] = (char)((uint)local_res20 & 1);
    local_48 = (undefined1 (**) [16])&param_6;
    *(int *)(param_2 + 0xc0) = param_5;
    if (param_5 == 0 || (param_4 & 1) != 0) {
      return 0;
    }
    FUN_14000b960((longlong)param_2);
    return 0;
  case 0x1b:
    uVar2 = *(ushort *)(*(longlong *)param_2 + 8);
    if ((uVar2 & 4) == 0) {
      return 0;
    }
    *(ushort *)(*(longlong *)param_2 + 8) = uVar2 & 0xffdb | 0x20;
    return 0;
  case 0x1c:
    local_48 = (undefined1 (**) [16])&local_res20;
    uVar10 = 0;
    DAT_14011cbcc = (uint)local_res10;
    if (param_3 != (undefined1 (*) [16])0x0) {
      uVar3 = **(uint **)(*(longlong *)param_3[2] + 0x18);
      uVar10 = (ulonglong)uVar3;
      if (uVar3 != 0) {
        DAT_14011cbcc = uVar3;
      }
    }
    uVar6 = FUN_1400020d0(uVar10,local_48,(longlong *)param_3,param_4);
    if ((int)uVar6 == 0) {
      DAT_14011e848 = 0;
      return 0;
    }
    return 0;
  case 0x1d:
    local_res10._0_1_ = SUB81(param_2,0);
    DAT_14011ca31 = local_res10._0_1_;
    return 0;
  case 0x1e:
    *(undefined8 *)*param_3 = 0;
    return 0;
  case 0x1f:
    switch((ulonglong)param_2 & 0xffffffff) {
    case 0:
      *(undefined4 *)*param_3 = DAT_14011ea48;
      return 0;
    case 1:
      DAT_14011ea48 = *(undefined4 *)*param_3;
      return 0;
    case 2:
      *(undefined4 *)*param_3 = DAT_14011ea4c;
      return 0;
    case 3:
      DAT_14011ea4c = *(undefined4 *)*param_3;
      return 0;
    default:
      return 0;
    }
  }
  FUN_1400d2d90(puVar9,puVar16,0x103);
  return 0;
  while( true ) {
    uVar26 = uVar10 / uVar12;
    uVar10 = uVar10 % (ulonglong)uVar12;
    uVar12 = 0;
    puVar20 = *(uint **)(puVar20 + uVar26 * 2 + 4);
    if (puVar20 == (uint *)0x0) break;
LAB_14001bfaa:
    uVar12 = puVar20[2];
    uVar11 = (uint)uVar10;
    if (uVar12 == 0) {
      if (*puVar20 < 0xf81) {
        uVar12 = (uint)((*(byte *)((longlong)puVar20 + (ulonglong)(uVar11 >> 3) + 0x10) >>
                         (uVar11 & 7) & 1) != 0);
      }
      else {
        uVar10 = (ulonglong)(uVar11 % 0x7c);
        uVar23 = puVar20[uVar10 + 4];
        uVar12 = 0;
        if (uVar23 != 0) {
          goto LAB_14001c023;
        }
      }
      break;
    }
  }
  goto LAB_14001c047;
  while( true ) {
    uVar23 = (int)uVar10 + 1;
    bVar27 = false;
    uVar10 = (ulonglong)uVar23;
    if (uVar23 == 0x7c) {
      uVar10 = 0;
    }
    uVar23 = puVar20[uVar10 + 4];
    if (uVar23 == 0) break;
LAB_14001c0f6:
    if (uVar23 == uVar15 + 1) {
      bVar27 = true;
      break;
    }
  }
LAB_14001c115:
  if ((((byte)(*pauVar8)[uVar11 >> 3] >> (uVar11 & 7) & 1) != 0) != bVar27) {
    uVar12 = uVar11;
    goto LAB_14001c136;
  }
  bVar27 = uVar11 == uVar3;
  uVar11 = uVar11 + 1;
  if (bVar27) goto LAB_14001c136;
  goto LAB_14001c05c;
  while( true ) {
    uVar23 = (int)uVar10 + 1;
    uVar12 = 0;
    uVar10 = (ulonglong)uVar23;
    if (uVar23 == 0x7c) {
      uVar10 = 0;
    }
    uVar23 = puVar20[uVar10 + 4];
    if (uVar23 == 0) break;
LAB_14001c023:
    if (uVar23 == uVar11 + 1) {
      uVar12 = 1;
      break;
    }
  }
LAB_14001c047:
  uVar12 = (uVar12 - uVar3) + uVar4;
  if (0 < (int)uVar3) {
    uVar11 = 1;
LAB_14001c05c:
    uVar10 = (ulonglong)(uVar11 - 1);
    bVar27 = false;
    if (uVar11 - 1 < uVar4) {
      puVar20 = puVar7;
      do {
        uVar23 = puVar20[2];
        uVar15 = (uint)uVar10;
        if (uVar23 == 0) {
          if (*puVar20 < 0xf81) {
            bVar27 = (*(byte *)((longlong)puVar20 + (ulonglong)(uVar15 >> 3) + 0x10) >> (uVar15 & 7)
                     & 1) != 0;
          }
          else {
            uVar10 = (ulonglong)(uVar15 % 0x7c);
            uVar23 = puVar20[uVar10 + 4];
            bVar27 = false;
            if (uVar23 != 0) {
              goto LAB_14001c0f6;
            }
          }
          break;
        }
        uVar26 = uVar10 / uVar23;
        uVar10 = uVar10 % (ulonglong)uVar23;
        bVar27 = false;
        puVar20 = *(uint **)(puVar20 + uVar26 * 2 + 4);
      } while (puVar20 != (uint *)0x0);
    }
    goto LAB_14001c115;
  }
LAB_14001c136:
  if (puVar9 != (undefined8 *)0x0) {
    if (DAT_14011ca28 != 0) {
      iVar5 = (*DAT_14011ca60)(puVar9);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar9);
  }
LAB_14001c16b:
  if (pauVar8 != (undefined1 (*) [16])0x0) {
    if (DAT_14011ca28 != 0) {
      iVar5 = (*DAT_14011ca60)(pauVar8);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar5;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar8);
  }
  FUN_140027dd0((longlong)puVar7);
  return uVar12;
}

