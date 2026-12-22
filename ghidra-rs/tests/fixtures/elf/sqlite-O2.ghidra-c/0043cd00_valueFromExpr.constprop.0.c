
undefined4
valueFromExpr_constprop_0(ulong param_1,byte *param_2,char param_3,char param_4,long *param_5)

{
  int iVar1;
  ulong uVar2;
  char cVar3;
  int iVar4;
  undefined4 uVar5;
  ulong *puVar6;
  size_t sVar7;
  undefined8 uVar8;
  long lVar9;
  char *pcVar10;
  byte bVar11;
  long in_FS_OFFSET;
  ulong *local_38;
  long local_30;
  
  bVar11 = *param_2;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_38 = (ulong *)0x0;
  if ((bVar11 == 0xb4) || (bVar11 == 0xad)) {
    do {
      do {
        param_2 = *(byte **)(param_2 + 0x10);
        bVar11 = *param_2;
      } while (bVar11 == 0xad);
    } while (bVar11 == 0xb4);
  }
  if (bVar11 == 0xaf) {
    bVar11 = param_2[2];
  }
  if (bVar11 == 0x24) {
    cVar3 = sqlite3AffinityType(*(undefined8 *)(param_2 + 8),0);
    uVar5 = valueFromExpr_constprop_0
                      (param_1,*(undefined8 *)(param_2 + 0x10),param_3,(int)cVar3,param_5);
    if (*param_5 != 0) {
      sqlite3VdbeMemCast(*param_5,(int)cVar3,1);
      applyAffinity(*param_5,(int)param_4,1);
    }
    goto LAB_0043ce77;
  }
  if (bVar11 == 0xac) {
    param_2 = *(byte **)(param_2 + 0x10);
    bVar11 = *param_2;
    if ((bVar11 & 0xfd) == 0x98) {
      iVar4 = -1;
      pcVar10 = "-";
LAB_0043cdba:
      switch(bVar11) {
      case 0x98:
      case 0x9a:
        goto switchD_0043cdd8_caseD_98;
      case 0x99:
        local_38 = (ulong *)sqlite3DbMallocZero(param_1,0x38);
        if (local_38 != (ulong *)0x0) {
          local_38[5] = param_1;
          *(undefined2 *)(local_38 + 1) = 1;
          lVar9 = *(long *)(param_2 + 8);
          sVar7 = strlen((char *)(lVar9 + 2));
          uVar5 = 0;
          iVar4 = ((uint)sVar7 & 0x3fffffff) - 1;
          uVar8 = sqlite3HexToBlob(param_1,(char *)(lVar9 + 2),iVar4);
          sqlite3VdbeMemSetStr(local_38,uVar8,(long)(iVar4 / 2),0,sqlite3OomFault);
          puVar6 = local_38;
          goto LAB_0043ce74;
        }
        goto LAB_0043d08a;
      default:
        goto switchD_0043cdd8_caseD_9b;
      case 0xa9:
        puVar6 = (ulong *)sqlite3DbMallocZero(param_1,0x38);
        if (puVar6 != (ulong *)0x0) {
          puVar6[5] = param_1;
          *(undefined2 *)(puVar6 + 1) = 4;
          *puVar6 = (ulong)(*(char *)(*(long *)(param_2 + 8) + 4) == '\0');
          local_38 = puVar6;
        }
      }
    }
    else {
      iVar4 = valueFromExpr_constprop_0(param_1,param_2,param_3,param_4,&local_38);
      puVar6 = local_38;
      if (iVar4 == 0) {
        if (local_38 == (ulong *)0x0) goto switchD_0043cdd8_caseD_9b;
        sqlite3VdbeMemNumerify_isra_0();
        uVar2 = *puVar6;
        if (((ushort)puVar6[1] & 8) == 0) {
          if (uVar2 == 0x8000000000000000) {
            *puVar6 = 0x43e0000000000000;
            *(ushort *)(puVar6 + 1) = (ushort)puVar6[1] & 0x3e40 | 8;
          }
          else {
            *puVar6 = -uVar2;
          }
        }
        else {
          *puVar6 = uVar2 ^ 0x8000000000000000;
        }
        applyAffinity(puVar6,(int)param_4,param_3);
        uVar5 = 0;
        puVar6 = local_38;
        goto LAB_0043ce74;
      }
    }
    uVar5 = 0;
  }
  else if (bVar11 < 0xad) {
    if (0x97 < bVar11) {
      iVar4 = 1;
      pcVar10 = "";
      goto LAB_0043cdba;
    }
    if (bVar11 != 0x74) {
      if (bVar11 != 0x78) goto switchD_0043cdd8_caseD_9b;
      puVar6 = (ulong *)sqlite3DbMallocZero(param_1,0x38);
      if (puVar6 != (ulong *)0x0) {
        puVar6[5] = param_1;
        uVar5 = 0;
        *(undefined2 *)(puVar6 + 1) = 1;
        goto LAB_0043ce74;
      }
      goto LAB_0043d08a;
    }
    iVar4 = 1;
    pcVar10 = "";
switchD_0043cdd8_caseD_98:
    local_38 = (ulong *)sqlite3DbMallocZero(param_1,0x38);
    if (local_38 == (ulong *)0x0) {
LAB_0043d08a:
      local_38 = (ulong *)0x0;
LAB_0043d093:
      sqlite3OomFault(param_1);
      if (local_38 != (ulong *)0x0) {
        sqlite3ValueFree_part_0();
      }
      uVar5 = 7;
      goto LAB_0043ce77;
    }
    local_38[5] = param_1;
    *(undefined2 *)(local_38 + 1) = 1;
    if ((param_2[5] & 4) == 0) {
      lVar9 = sqlite3MPrintf(param_1,"%s%s",pcVar10,*(undefined8 *)(param_2 + 8));
      if (lVar9 == 0) goto LAB_0043d093;
      if (local_38 != (ulong *)0x0) {
        sqlite3VdbeMemSetStr(local_38,lVar9,0xffffffffffffffff,1,sqlite3OomFault);
      }
    }
    else {
      iVar1 = *(int *)(param_2 + 8);
      *(undefined2 *)(local_38 + 1) = 4;
      *local_38 = (long)iVar1 * (long)iVar4;
    }
    if (((bVar11 & 0xfd) == 0x98) && (param_4 == 'A')) {
      applyAffinity(local_38,0x43,1);
    }
    else {
      applyAffinity(local_38,(int)param_4,1);
    }
    if (((ushort)local_38[1] & 0x2c) != 0) {
      *(ushort *)(local_38 + 1) = (ushort)local_38[1] & 0xfffd;
    }
    uVar5 = 0;
    puVar6 = local_38;
    if (((param_3 != '\x01') && ((local_38[1] & 2) != 0)) &&
       (*(char *)((long)local_38 + 10) != param_3)) {
      uVar5 = sqlite3VdbeMemTranslate(local_38,param_3);
      puVar6 = local_38;
    }
  }
  else {
switchD_0043cdd8_caseD_9b:
    uVar5 = 0;
    puVar6 = (ulong *)0x0;
  }
LAB_0043ce74:
  *param_5 = (long)puVar6;
LAB_0043ce77:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar5;
}

