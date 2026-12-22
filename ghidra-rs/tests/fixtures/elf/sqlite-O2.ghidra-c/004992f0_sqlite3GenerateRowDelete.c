
void sqlite3GenerateRowDelete
               (long *param_1,undefined8 *param_2,long param_3,int param_4,undefined4 param_5,
               undefined4 param_6,short param_7,undefined1 param_8,undefined1 param_9,char param_10,
               int param_11)

{
  int iVar1;
  int iVar2;
  long *plVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  long lVar7;
  long lVar8;
  int iVar9;
  byte *pbVar10;
  byte bVar11;
  short sVar12;
  int iVar13;
  char *pcVar14;
  int iVar15;
  char cVar16;
  undefined8 uStack_80;
  int local_58;
  uint local_4c;
  
  plVar3 = (long *)param_1[2];
  local_58 = param_11;
  iVar1 = *(int *)((long)param_1 + 0x44);
  iVar4 = iVar1 + -1;
  *(int *)((long)param_1 + 0x44) = iVar4;
  cVar16 = (-((*(uint *)(param_2 + 6) & 0x80) == 0) & 3U) + 0x1e;
  if (param_10 == '\0') {
    uStack_80 = 0x49979f;
    sqlite3VdbeAddOp4Int(plVar3,cVar16,param_4,iVar4,param_6,(int)param_7);
  }
  if (((*(byte *)(*param_1 + 0x31) & 0x40) == 0) || (*(char *)((long)param_2 + 0x3f) != '\0')) {
    iVar13 = 0;
    if (param_3 != 0) goto LAB_004993bd;
LAB_004994d5:
    if (*(char *)((long)param_2 + 0x3f) != '\x02') goto LAB_00499600;
LAB_004994e0:
    bVar11 = *(byte *)(*param_1 + 0x31);
  }
  else {
    uStack_80 = 0x4993b2;
    lVar7 = findElementWithHash(param_2[0xc] + 0x50,*param_2,0);
    if (((*(long *)(lVar7 + 0x10) != 0) || (param_2[9] != 0)) || (iVar13 = 0, param_3 != 0)) {
LAB_004993bd:
      local_4c = sqlite3TriggerColmask(param_1,param_3,0,0,3,param_2,param_9);
      if (((*(byte *)(*param_1 + 0x31) & 0x40) != 0) && (*(char *)((long)param_2 + 0x3f) == '\0')) {
        uVar6 = sqlite3FkOldmask_part_0(param_1,param_2);
        local_4c = local_4c | uVar6;
      }
      iVar2 = (int)param_1[7];
      iVar9 = 0;
      iVar13 = iVar2 + 1;
      *(int *)(param_1 + 7) = iVar2 + 1 + (int)*(short *)((long)param_2 + 0x36);
      sqlite3VdbeAddOp3(plVar3,0x4e,param_6,iVar13,0);
      if (0 < *(short *)((long)param_2 + 0x36)) {
        do {
          if (local_4c != 0xffffffff) {
            while( true ) {
              if (0x1f < iVar9) goto LAB_0049947c;
              if ((1 << ((byte)iVar9 & 0x1f) & local_4c) != 0) break;
              iVar9 = iVar9 + 1;
              if (*(short *)((long)param_2 + 0x36) <= iVar9) goto LAB_0049947c;
            }
          }
          iVar5 = iVar9;
          if ((*(byte *)(param_2 + 6) & 0x20) != 0) {
            iVar5 = sqlite3TableColumnToStorage_part_0(param_2,iVar9);
          }
          iVar15 = iVar9 + 1;
          sqlite3ExprCodeGetColumnOfTable
                    (plVar3,param_2,param_4,iVar9,iVar2 + 2 + (int)(short)iVar5);
          iVar9 = iVar15;
        } while (iVar15 < *(short *)((long)param_2 + 0x36));
      }
LAB_0049947c:
      lVar7 = plVar3[0x13];
      sqlite3CodeRowTrigger(param_1,param_3,0x7f,0,1,param_2,iVar13,param_9,iVar4);
      if ((int)lVar7 < (int)plVar3[0x13]) {
        sqlite3VdbeAddOp4Int(plVar3,cVar16,param_4,iVar4,param_6,(int)param_7);
        local_58 = -1;
      }
      uStack_80 = 0x4994d5;
      sqlite3FkCheck(param_1,param_2,iVar13,0,0,0);
      goto LAB_004994d5;
    }
LAB_00499600:
    sqlite3GenerateRowIndexDelete_isra_0
              (param_1,param_2[2],*(undefined4 *)(param_2 + 6),param_4,param_5,0,local_58);
    sqlite3VdbeAddOp3(plVar3,0x80,param_4,param_8,0);
    if (*(char *)((long)param_1 + 0x1e) == '\0') {
LAB_0049969f:
      if (*(char *)(*plVar3 + 99) == '\0') {
        lVar7 = (long)(int)plVar3[0x13] * 3 + -3;
        lVar8 = plVar3[0x12];
        *(undefined1 *)(lVar8 + 1 + lVar7 * 8) = 0xfa;
        *(undefined8 **)(lVar8 + 0x10 + lVar7 * 8) = param_2;
      }
    }
    else {
      pbVar10 = (byte *)*param_2;
      if (pbVar10 != (byte *)0x0) {
        pcVar14 = "sqlite_stat1";
        do {
          bVar11 = *pbVar10;
          if (bVar11 == *pcVar14) {
            if (bVar11 == 0) goto LAB_0049969f;
          }
          else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[(byte)*pcVar14]) break;
          pbVar10 = pbVar10 + 1;
          pcVar14 = pcVar14 + 1;
        } while( true );
      }
    }
    bVar11 = param_4 != local_58 & (byte)~(byte)((uint)local_58 >> 0x18) >> 7;
    if (param_10 == '\0') {
      if (bVar11 != 0) goto LAB_00499838;
      iVar2 = (int)plVar3[0x13];
      sVar12 = 0;
LAB_004996f5:
      lVar7 = (long)iVar2;
      if (iVar2 < 1) goto LAB_004994e0;
      lVar8 = plVar3[0x12];
    }
    else {
      lVar7 = (long)(int)plVar3[0x13];
      if ((int)plVar3[0x13] < 1) {
        if (bVar11 == 0) goto LAB_004994e0;
LAB_00499838:
        sqlite3VdbeAddOp3(plVar3,0x80,local_58,0,0,uStack_80);
        iVar2 = (int)plVar3[0x13];
        sVar12 = (ushort)(param_10 == '\x02') * 2;
        goto LAB_004996f5;
      }
      lVar8 = plVar3[0x12];
      *(undefined2 *)(lVar8 + 2 + (lVar7 * 3 + -3) * 8) = 4;
      if (bVar11 != 0) goto LAB_00499838;
      sVar12 = (ushort)(param_10 == '\x02') * 2;
    }
    *(short *)(lVar8 + 2 + (lVar7 * 3 + -3) * 8) = sVar12;
    bVar11 = *(byte *)(*param_1 + 0x31);
  }
  if ((bVar11 & 0x40) != 0) {
    lVar7 = findElementWithHash(param_2[0xc] + 0x50,*param_2,0);
    for (lVar7 = *(long *)(lVar7 + 0x10); lVar7 != 0; lVar7 = *(long *)(lVar7 + 0x18)) {
      lVar8 = fkActionTrigger(param_1,param_2,lVar7,0);
      if (lVar8 != 0) {
        sqlite3CodeRowTriggerDirect(param_1,lVar8,param_2,iVar13,2,0);
      }
    }
  }
  sqlite3CodeRowTrigger(param_1,param_3,0x7f,0,2,param_2,iVar13,param_9,iVar4);
  lVar7 = plVar3[3];
  if (*(int *)(lVar7 + 0x44) + *(int *)(lVar7 + 0x48) < 0) {
    resizeResolveLabel(lVar7,plVar3);
    return;
  }
  *(int *)(*(long *)(lVar7 + 0x50) + (long)-iVar1 * 4) = (int)plVar3[0x13];
  return;
}

