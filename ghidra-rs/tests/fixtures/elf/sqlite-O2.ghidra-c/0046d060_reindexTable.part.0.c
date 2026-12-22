
void reindexTable_part_0(long *param_1,long param_2,long param_3)

{
  byte bVar1;
  ushort uVar2;
  long *plVar3;
  int iVar4;
  long lVar5;
  uint uVar6;
  long lVar7;
  long lVar8;
  
  lVar8 = *(long *)(param_2 + 0x10);
  while( true ) {
    if (lVar8 == 0) {
      return;
    }
    if (param_3 != 0) break;
LAB_0046d099:
    lVar7 = *(long *)(param_2 + 0x60);
    if (lVar7 == 0) {
      plVar3 = (long *)param_1[0x14];
      if ((long *)param_1[0x14] == (long *)0x0) {
        plVar3 = param_1;
      }
      uVar6 = 0;
    }
    else {
      if (lVar7 == *(long *)(*(long *)(*param_1 + 0x20) + 0x18)) {
        uVar6 = 1;
        iVar4 = 0;
      }
      else {
        iVar4 = 0;
        plVar3 = (long *)(*(long *)(*param_1 + 0x20) + 0x38);
        do {
          iVar4 = iVar4 + 1;
          lVar5 = *plVar3;
          plVar3 = plVar3 + 4;
        } while (lVar7 != lVar5);
        uVar6 = 1 << ((byte)iVar4 & 0x1f);
      }
      plVar3 = (long *)param_1[0x14];
      if ((long *)param_1[0x14] == (long *)0x0) {
        plVar3 = param_1;
      }
      if (((*(uint *)((long)plVar3 + 0x74) & uVar6) == 0) &&
         (*(uint *)((long)plVar3 + 0x74) = *(uint *)((long)plVar3 + 0x74) | uVar6, iVar4 == 1)) {
        sqlite3OpenTempDatabase(plVar3);
      }
    }
    *(uint *)(plVar3 + 0xe) = *(uint *)(plVar3 + 0xe) | uVar6;
    sqlite3RefillIndex(param_1,lVar8,0xffffffff);
    lVar8 = *(long *)(lVar8 + 0x28);
  }
  do {
    uVar2 = *(ushort *)(lVar8 + 0x60);
    if (uVar2 == 0) {
      lVar8 = *(long *)(lVar8 + 0x28);
      if (lVar8 == 0) {
        return;
      }
      uVar2 = *(ushort *)(lVar8 + 0x60);
      if (uVar2 != 0) goto LAB_0046d14c;
    }
    else {
LAB_0046d14c:
      lVar7 = 0;
      do {
        if (-1 < *(short *)(*(long *)(lVar8 + 8) + lVar7 * 2)) {
          lVar5 = 0;
          do {
            bVar1 = *(byte *)(*(long *)(*(long *)(lVar8 + 0x40) + lVar7 * 8) + lVar5);
            if (bVar1 == *(byte *)(param_3 + lVar5)) {
              if (bVar1 == 0) goto LAB_0046d099;
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(param_3 + lVar5)])
            break;
            lVar5 = lVar5 + 1;
          } while( true );
        }
        lVar7 = lVar7 + 1;
      } while ((int)lVar7 < (int)(uint)uVar2);
    }
    lVar8 = *(long *)(lVar8 + 0x28);
    if (lVar8 == 0) {
      return;
    }
  } while( true );
}

