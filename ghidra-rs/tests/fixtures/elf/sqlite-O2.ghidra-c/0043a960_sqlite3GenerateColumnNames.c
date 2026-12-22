
void sqlite3GenerateColumnNames(long *param_1,long param_2)

{
  char cVar1;
  short sVar2;
  long lVar3;
  long *plVar4;
  int *piVar5;
  ulong uVar6;
  char *pcVar7;
  undefined8 *puVar8;
  long lVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  int *piVar12;
  char *pcVar13;
  long lVar14;
  int *piVar15;
  int iVar16;
  long in_FS_OFFSET;
  long *local_78;
  undefined8 local_70;
  undefined8 local_60;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*(char *)((long)param_1 + 0x10b) == '\0') && (*(char *)((long)param_1 + 0x1c) == '\0')) {
    lVar3 = *param_1;
    plVar4 = (long *)param_1[2];
    do {
      lVar14 = param_2;
      param_2 = *(long *)(lVar14 + 0x50);
    } while (*(long *)(lVar14 + 0x50) != 0);
    piVar5 = *(int **)(lVar14 + 0x20);
    uVar11 = *(undefined8 *)(lVar14 + 0x28);
    *(undefined1 *)((long)param_1 + 0x1c) = 1;
    uVar6 = *(ulong *)(lVar3 + 0x30);
    sqlite3VdbeSetNumCols(plVar4,*piVar5);
    if (0 < *piVar5) {
      piVar12 = piVar5 + 2;
      lVar14 = 0;
      iVar16 = 0;
      piVar15 = piVar12;
      do {
        pcVar13 = *(char **)(piVar15 + 2);
        lVar9 = (long)iVar16;
        pcVar7 = *(char **)piVar15;
        iVar16 = iVar16 + 1;
        if (pcVar13 == (char *)0x0) {
          if (((uVar6 & 0x44) == 0) || (*pcVar7 != -0x5a)) {
            uVar10 = sqlite3MPrintf(lVar3,"column%d",iVar16);
LAB_0043aa30:
            cVar1 = *(char *)(*plVar4 + 99);
          }
          else {
LAB_0043ab98:
            sVar2 = *(short *)(pcVar7 + 0x30);
            puVar8 = *(undefined8 **)(pcVar7 + 0x40);
            if (sVar2 < 0) {
              sVar2 = *(short *)((long)puVar8 + 0x34);
              pcVar13 = "rowid";
              if (-1 < sVar2) goto LAB_0043aba5;
            }
            else {
LAB_0043aba5:
              pcVar13 = *(char **)((long)sVar2 * 0x10 + puVar8[1]);
            }
            if ((uVar6 & 4) == 0) goto LAB_0043ab60;
            uVar10 = sqlite3MPrintf(lVar3,"%s.%s",*puVar8,pcVar13);
            cVar1 = *(char *)(*plVar4 + 99);
          }
          if (cVar1 == '\0') {
            sqlite3VdbeMemSetStr(plVar4[0x14] + lVar14,uVar10,0xffffffffffffffff,1,sqlite3OomFault);
          }
        }
        else {
          if ((*(byte *)((long)piVar5 + lVar9 * 0x18 + 0x19) & 3) != 0) {
            if (((uVar6 & 0x44) == 0) || (*pcVar7 != -0x5a)) {
              uVar10 = sqlite3DbStrDup(lVar3);
              goto LAB_0043aa30;
            }
            goto LAB_0043ab98;
          }
LAB_0043ab60:
          if (*(char *)(*plVar4 + 99) == '\0') {
            sqlite3VdbeMemSetStr
                      (plVar4[0x14] + lVar14,pcVar13,0xffffffffffffffff,1,0xffffffffffffffff);
          }
        }
        piVar15 = piVar15 + 6;
        lVar14 = lVar14 + 0x38;
      } while (iVar16 < *piVar5);
      local_60 = 0;
      plVar4 = (long *)param_1[2];
      local_78 = param_1;
      local_70 = uVar11;
      if (0 < *piVar5) {
        iVar16 = 0;
        do {
          uVar11 = columnTypeImpl(&local_78,*(undefined8 *)piVar12);
          if (*(char *)(*plVar4 + 99) == '\0') {
            sqlite3VdbeMemSetStr
                      ((long)(int)((uint)*(ushort *)(plVar4 + 0x19) + iVar16) * 0x38 + plVar4[0x14],
                       uVar11,0xffffffffffffffff,1,0xffffffffffffffff);
          }
          iVar16 = iVar16 + 1;
          piVar12 = piVar12 + 6;
        } while (iVar16 < *piVar5);
      }
    }
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

