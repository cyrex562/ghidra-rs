
int sqlite3Prepare(long param_1,long param_2,int param_3,uint param_4,undefined8 param_5,
                  undefined8 *param_6,long *param_7)

{
  int *piVar1;
  uint uVar2;
  undefined8 *puVar3;
  long lVar4;
  uint *puVar5;
  int iVar6;
  undefined8 uVar7;
  long lVar8;
  long lVar9;
  long *plVar10;
  undefined8 *puVar11;
  undefined8 *puVar12;
  ulong uVar13;
  long in_FS_OFFSET;
  long local_1e0;
  long local_1d8 [2];
  undefined8 *local_1c8;
  int local_1c0;
  char local_1bb;
  undefined1 local_1b4;
  byte local_1b3;
  undefined8 local_e0 [6];
  undefined8 local_b0;
  long local_a8;
  long local_68;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_1e0 = 0;
  plVar10 = local_1d8;
  for (lVar9 = 0x19; lVar9 != 0; lVar9 = lVar9 + -1) {
    *plVar10 = 0;
    plVar10 = plVar10 + 1;
  }
  puVar11 = local_e0;
  for (lVar9 = 0x13; lVar9 != 0; lVar9 = lVar9 + -1) {
    *puVar11 = 0;
    puVar11 = puVar11 + 1;
  }
  if ((param_4 & 1) != 0) {
    *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
    local_1b4 = 1;
    *(undefined2 *)(param_1 + 0x19c) = 0;
  }
  local_1b3 = (byte)(param_4 >> 2) & 1;
  local_b0 = param_5;
  if ((*(char *)(param_1 + 0x6b) == '\0') && (0 < *(int *)(param_1 + 0x28))) {
    puVar11 = *(undefined8 **)(param_1 + 0x20);
    puVar12 = puVar11 + (long)*(int *)(param_1 + 0x28) * 4;
    do {
      puVar3 = (undefined8 *)puVar11[1];
      if (puVar3 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar3[1] + 8) = *puVar3;
        iVar6 = querySharedCacheTableLock(puVar3,1,1);
        if (iVar6 != 0) {
          iVar6 = 0x106;
          sqlite3ErrorWithMsg(param_1,0x106,"database schema is locked: %s",*puVar11);
          goto LAB_004ae311;
        }
      }
      puVar11 = puVar11 + 4;
    } while (puVar12 != puVar11);
  }
  puVar11 = *(undefined8 **)(param_1 + 0x240);
  if (puVar11 != (undefined8 *)0x0) {
    *(undefined8 *)(param_1 + 0x240) = 0;
    for (lVar9 = *(long *)(param_1 + 8); lVar9 != 0; lVar9 = *(long *)(lVar9 + 0x10)) {
      *(byte *)(lVar9 + 0xce) = *(byte *)(lVar9 + 0xce) & 0xfc | 1;
    }
    do {
      while( true ) {
        puVar12 = (undefined8 *)puVar11[5];
        piVar1 = (int *)(puVar11 + 3);
        *piVar1 = *piVar1 + -1;
        uVar7 = *puVar11;
        if (*piVar1 == 0) break;
        puVar11 = puVar12;
        if (puVar12 == (undefined8 *)0x0) goto LAB_004ae1a8;
      }
      lVar9 = puVar11[1];
      plVar10 = (long *)puVar11[2];
      piVar1 = (int *)(lVar9 + 0x10);
      *piVar1 = *piVar1 + -1;
      if (*piVar1 == 0) {
        if (*(code **)(lVar9 + 0x20) != (code *)0x0) {
          (**(code **)(lVar9 + 0x20))(*(undefined8 *)(lVar9 + 0x18));
        }
        sqlite3DbFreeNN(uVar7,lVar9);
      }
      if (plVar10 != (long *)0x0) {
        (**(code **)(*plVar10 + 0x20))(plVar10);
      }
      sqlite3DbFreeNN(uVar7,puVar11);
      puVar11 = puVar12;
    } while (puVar12 != (undefined8 *)0x0);
  }
LAB_004ae1a8:
  local_1d8[0] = param_1;
  if ((param_3 < 0) || ((param_3 != 0 && (*(char *)(param_2 + -1 + (long)param_3) == '\0')))) {
    sqlite3RunParser_constprop_0(local_1d8,param_2,&local_1e0);
  }
  else {
    if (*(int *)(param_1 + 0x8c) < param_3) {
      sqlite3ErrorWithMsg(param_1,0x12,"statement too long");
      iVar6 = apiHandleError(param_1,0x12);
      goto LAB_004ae311;
    }
    lVar9 = sqlite3DbStrNDup(param_1,param_2,(long)param_3);
    if (lVar9 == 0) {
      local_a8 = param_3 + param_2;
    }
    else {
      sqlite3RunParser_constprop_0(local_1d8,lVar9,&local_1e0);
      local_a8 = (local_a8 - lVar9) + param_2;
      sqlite3DbFreeNN(param_1);
    }
  }
  puVar11 = local_1c8;
  if (param_7 != (long *)0x0) {
    *param_7 = local_a8;
  }
  if ((*(char *)(param_1 + 0xc5) == '\0') && (local_1c8 != (undefined8 *)0x0)) {
    *(char *)((long)local_1c8 + 0xcc) = (char)param_4;
    if (-1 < (char)param_4) {
      *(undefined4 *)((long)local_1c8 + 0x11c) = 0;
    }
    uVar7 = sqlite3DbStrNDup(*local_1c8,param_2,(long)((int)local_a8 - (int)param_2));
    puVar11[0x1f] = uVar7;
  }
  lVar9 = local_1d8[0];
  if (*(char *)(param_1 + 99) == '\0') {
    if ((local_1c0 != 0) && (local_1c0 != 0x65)) {
      if ((local_1bb != '\0') && (0 < *(int *)(local_1d8[0] + 0x28))) {
        uVar13 = 0;
        do {
          lVar8 = *(long *)(lVar9 + 0x20) + uVar13 * 0x20;
          puVar11 = *(undefined8 **)(lVar8 + 8);
          if (puVar11 != (undefined8 *)0x0) {
            if (*(char *)(puVar11 + 2) == '\0') {
              iVar6 = sqlite3BtreeBeginTrans(puVar11,0,0);
              if ((iVar6 == 7) || (iVar6 == 0xc0a)) {
                sqlite3OomFault(lVar9);
                local_1c0 = 7;
                break;
              }
              if (iVar6 != 0) break;
              lVar8 = puVar11[1];
              uVar7 = *puVar11;
              puVar5 = *(uint **)(uVar13 * 0x20 + *(long *)(lVar9 + 0x20) + 0x18);
              *(undefined8 *)(lVar8 + 8) = uVar7;
              uVar2 = *(uint *)(*(long *)(*(long *)(lVar8 + 0x18) + 0x50) + 0x28);
              if (*puVar5 !=
                  (uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18))
              {
                sqlite3ResetOneSchema(lVar9,uVar13 & 0xffffffff);
                lVar8 = puVar11[1];
                uVar7 = *puVar11;
                local_1c0 = 0x11;
              }
              *(undefined8 *)(lVar8 + 8) = uVar7;
              if ((*(char *)(puVar11 + 2) != '\x02') ||
                 (iVar6 = sqlite3BtreeCommitPhaseOne_part_0(puVar11), iVar6 == 0)) {
                sqlite3BtreeCommitPhaseTwo(puVar11);
              }
            }
            else {
              lVar4 = puVar11[1];
              puVar5 = *(uint **)(lVar8 + 0x18);
              *(undefined8 *)(lVar4 + 8) = *puVar11;
              uVar2 = *(uint *)(*(long *)(*(long *)(lVar4 + 0x18) + 0x50) + 0x28);
              if ((uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18)
                  != *puVar5) {
                sqlite3ResetOneSchema(lVar9,uVar13 & 0xffffffff);
                local_1c0 = 0x11;
              }
            }
          }
          uVar13 = uVar13 + 1;
        } while ((int)uVar13 < *(int *)(lVar9 + 0x28));
      }
      goto LAB_004ae27d;
    }
    *param_6 = local_1c8;
    lVar9 = *(long *)(param_1 + 0x188);
    *(undefined4 *)(param_1 + 0x50) = 0;
    if (lVar9 != 0) {
      if ((*(byte *)(lVar9 + 9) & 0x24) == 0) {
        *(undefined2 *)(lVar9 + 8) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull();
      }
    }
LAB_004ae394:
    iVar6 = 0;
  }
  else {
    local_1c0 = 7;
    local_1bb = '\0';
LAB_004ae27d:
    if (local_1c8 != (undefined8 *)0x0) {
      if ((*(int *)((long)local_1c8 + 0x24) == 0x2df20da3) ||
         (*(int *)((long)local_1c8 + 0x24) == 0x319c2973)) {
        sqlite3VdbeReset(local_1c8);
      }
      sqlite3VdbeDelete(local_1c8);
    }
    iVar6 = local_1c0;
    lVar9 = local_1e0;
    if (local_1e0 == 0) {
      *(int *)(param_1 + 0x50) = local_1c0;
      if ((local_1c0 == 0) && (*(long *)(param_1 + 0x188) == 0)) goto LAB_004ae394;
      sqlite3ErrorFinish(param_1,local_1c0);
    }
    else {
      sqlite3ErrorWithMsg(param_1,local_1c0,&DAT_004b7643,local_1e0);
      sqlite3DbFreeNN(param_1,lVar9);
    }
  }
  while (local_68 != 0) {
    local_68 = *(long *)(local_68 + 8);
    sqlite3DbFreeNN(param_1);
  }
LAB_004ae311:
  sqlite3ParserReset(local_1d8);
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar6;
}

