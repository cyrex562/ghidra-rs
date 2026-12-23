
void sqlite3UpsertDoUpdate(undefined8 *param_1,long *param_2,long param_3,long param_4,int param_5)

{
  byte bVar1;
  undefined8 *puVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  char cVar6;
  ushort uVar7;
  int iVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  long *plVar11;
  undefined1 *puVar12;
  undefined4 *puVar13;
  ulong uVar14;
  undefined8 uVar15;
  ulong uVar16;
  long lVar17;
  long *plVar18;
  long lVar19;
  long *plVar20;
  
  plVar20 = (long *)param_1[2];
  uVar15 = *param_1;
  iVar4 = *(int *)((long)param_2 + 0x4c);
  plVar18 = param_2;
  do {
    if ((*plVar18 == 0) || (plVar18[7] == param_4)) break;
    plVar18 = (long *)plVar18[4];
  } while (plVar18 != (long *)0x0);
  if ((param_4 != 0) && (param_5 != iVar4)) {
    if (*(char *)(param_3 + 0x30) < '\0') {
      plVar11 = (long *)(param_3 + 0x10);
      do {
        lVar17 = *plVar11;
        plVar11 = (long *)(lVar17 + 0x28);
      } while ((*(ushort *)(lVar17 + 99) & 3) != 2);
      uVar7 = *(ushort *)(lVar17 + 0x5e);
      uVar5 = *(int *)(param_1 + 7) + 1;
      *(uint *)(param_1 + 7) = *(int *)(param_1 + 7) + (uint)uVar7;
      if (uVar7 != 0) {
        uVar16 = 0;
        do {
          if ((ulong)*(ushort *)(param_4 + 0x60) != 0) {
            uVar14 = 0;
            do {
              if (*(short *)(*(long *)(lVar17 + 8) + uVar16 * 2) ==
                  *(short *)(*(long *)(param_4 + 8) + uVar14 * 2)) {
                iVar8 = (int)(short)uVar14;
                goto LAB_010e2060;
              }
              uVar14 = uVar14 + 1;
            } while (*(ushort *)(param_4 + 0x60) != uVar14);
          }
          iVar8 = -1;
LAB_010e2060:
          iVar3 = (int)plVar20[0x13];
          if (iVar3 < *(int *)((long)plVar20 + 0x9c)) {
            puVar13 = (undefined4 *)(plVar20[0x12] + (long)iVar3 * 0x18);
            *(int *)(plVar20 + 0x13) = iVar3 + 1;
            *puVar13 = 0x5c;
            puVar13[1] = param_5;
            puVar13[2] = iVar8;
            puVar13[3] = (int)uVar16 + uVar5;
            *(undefined8 *)(puVar13 + 4) = 0;
          }
          else {
            growOp3(plVar20,0x5c,param_5,iVar8,uVar16 + uVar5);
          }
          uVar16 = uVar16 + 1;
        } while (uVar16 != uVar7);
      }
      iVar8 = (int)plVar20[0x13];
      if (iVar8 < *(int *)((long)plVar20 + 0x9c)) {
        puVar13 = (undefined4 *)(plVar20[0x12] + (long)iVar8 * 0x18);
        *(int *)(plVar20 + 0x13) = iVar8 + 1;
        *puVar13 = 0x1f;
        puVar13[1] = iVar4;
        puVar13[2] = 0;
        puVar13[3] = uVar5;
        *(undefined8 *)(puVar13 + 4) = 0;
      }
      else {
        iVar8 = growOp3(plVar20,0x1f,iVar4,0,(ulong)uVar5);
      }
      if (*(char *)(*plVar20 + 99) == '\0') {
        lVar17 = plVar20[0x12] + (long)iVar8 * 0x18;
        *(undefined1 *)(lVar17 + 1) = 0xfd;
        *(uint *)(lVar17 + 0x10) = (uint)uVar7;
      }
      sqlite3VdbeAddOp4(plVar20,0x45,0xb,2,0,"corrupt database",0xffffffff);
      cVar6 = *(char *)(*plVar20 + 99);
      puVar2 = param_1;
      if ((undefined8 *)param_1[0x14] != (undefined8 *)0x0) {
        puVar2 = (undefined8 *)param_1[0x14];
      }
      lVar17 = plVar20[0x13];
      *(undefined1 *)((long)puVar2 + 0x21) = 1;
      if (cVar6 == '\0') {
        iVar4 = (int)lVar17 + -1;
        if (-1 < iVar8) {
          iVar4 = iVar8;
        }
        puVar12 = (undefined1 *)(plVar20[0x12] + (long)iVar4 * 0x18);
      }
      else {
        puVar12 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar12 + 8) = (int)lVar17;
    }
    else {
      if (*(char *)((long)param_1 + 0x1f) == '\0') {
        iVar8 = *(int *)(param_1 + 7) + 1;
        *(int *)(param_1 + 7) = iVar8;
      }
      else {
        bVar1 = *(char *)((long)param_1 + 0x1f) - 1;
        *(byte *)((long)param_1 + 0x1f) = bVar1;
        iVar8 = *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200);
      }
      iVar3 = (int)plVar20[0x13];
      if (iVar3 < *(int *)((long)plVar20 + 0x9c)) {
        puVar13 = (undefined4 *)(plVar20[0x12] + (long)iVar3 * 0x18);
        *(int *)(plVar20 + 0x13) = iVar3 + 1;
        *puVar13 = 0x8c;
        puVar13[1] = param_5;
        puVar13[2] = iVar8;
        puVar13[3] = 0;
        *(undefined8 *)(puVar13 + 4) = 0;
      }
      else {
        growOp3(plVar20,0x8c,param_5,iVar8,0);
      }
      iVar3 = (int)plVar20[0x13];
      if (iVar3 < *(int *)((long)plVar20 + 0x9c)) {
        puVar13 = (undefined4 *)(plVar20[0x12] + (long)iVar3 * 0x18);
        *(int *)(plVar20 + 0x13) = iVar3 + 1;
        *puVar13 = 0x20;
        puVar13[1] = iVar4;
        puVar13[2] = 0;
        puVar13[3] = iVar8;
        *(undefined8 *)(puVar13 + 4) = 0;
      }
      else {
        growOp3(plVar20,0x20,iVar4,0,iVar8);
      }
      if (iVar8 != 0) {
        bVar1 = *(byte *)((long)param_1 + 0x1f);
        if (bVar1 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar1 + 1;
          *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200) = iVar8;
        }
      }
    }
  }
  uVar9 = sqlite3SrcListDup(uVar15,param_2[8],0);
  if (0 < *(short *)(param_3 + 0x36)) {
    lVar17 = 0;
    lVar19 = 9;
    do {
      if (*(char *)(*(long *)(param_3 + 8) + lVar19) == 'E') {
        iVar4 = (int)plVar20[0x13];
        uVar5 = *(uint *)(param_2 + 9);
        if (iVar4 < *(int *)((long)plVar20 + 0x9c)) {
          puVar13 = (undefined4 *)(plVar20[0x12] + (long)iVar4 * 0x18);
          *(int *)(plVar20 + 0x13) = iVar4 + 1;
          *puVar13 = 0x55;
          puVar13[1] = (int)(lVar17 + (ulong)uVar5);
          *(undefined8 *)(puVar13 + 2) = 0;
          *(undefined8 *)(puVar13 + 4) = 0;
        }
        else {
          growOp3(plVar20,0x55,lVar17 + (ulong)uVar5,0,0);
        }
      }
      lVar17 = lVar17 + 1;
      lVar19 = lVar19 + 0x10;
    } while (lVar17 < *(short *)(param_3 + 0x36));
  }
  uVar10 = sqlite3ExprListDup(uVar15,plVar18[2],0);
  if (plVar18[3] == 0) {
    uVar15 = 0;
  }
  else {
    uVar15 = exprDup(uVar15,plVar18[3],0,0);
  }
  sqlite3Update(param_1,uVar9,uVar10,uVar15,2,plVar18);
  return;
}

