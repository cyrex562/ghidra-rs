
int pagerUndoCallback(long param_1,ulong param_2)

{
  ushort uVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  short sVar5;
  long *plVar6;
  long lVar7;
  code *pcVar8;
  long lVar9;
  long lVar10;
  long lVar11;
  long *plVar12;
  
  lVar3 = (*DAT_01118628)(*(undefined8 *)(*(long *)(param_1 + 0x118) + 0x40),param_2,0);
  iVar2 = 0;
  if (lVar3 != 0) {
    plVar12 = *(long **)(lVar3 + 8);
    lVar4 = *(long *)(param_1 + 0x118);
    if (*plVar12 == 0) {
      plVar12 = (long *)pcacheFetchFinishWithInit(lVar4,param_2 & 0xffffffff,lVar3);
      iVar2 = 0;
      if (plVar12 == (long *)0x0) goto LAB_01056b78;
      sVar5 = *(short *)((long)plVar12 + 0x36);
    }
    else {
      sVar5 = *(short *)((long)plVar12 + 0x36) + 1;
      *(int *)(lVar4 + 0x18) = *(int *)(lVar4 + 0x18) + 1;
      *(short *)((long)plVar12 + 0x36) = sVar5;
    }
    if (sVar5 == 1) {
      plVar6 = (long *)plVar12[3];
      if ((*(ushort *)((long)plVar12 + 0x34) >> 1 & 1) != 0) {
        lVar3 = plVar12[8];
        if ((long *)plVar6[2] == plVar12) {
          plVar6[2] = lVar3;
          lVar4 = plVar12[7];
          if (lVar4 != 0) goto LAB_01056aec;
LAB_01056b90:
          plVar6[1] = lVar3;
          if (lVar3 == 0) {
            *plVar6 = 0;
            *(undefined1 *)((long)plVar6 + 0x2d) = 2;
            goto LAB_01056b9c;
          }
        }
        else {
          lVar4 = plVar12[7];
          if (lVar4 == 0) goto LAB_01056b90;
LAB_01056aec:
          *(long *)(lVar4 + 0x40) = lVar3;
          if (lVar3 == 0) {
            *plVar6 = lVar4;
            goto LAB_01056b9c;
          }
        }
        *(long *)(lVar3 + 0x38) = lVar4;
      }
LAB_01056b9c:
      pcVar8 = DAT_01118630;
      lVar3 = *plVar12;
      *(int *)(plVar6 + 3) = (int)plVar6[3] + -1;
      (*pcVar8)(plVar6[8],lVar3,1);
      iVar2 = 0;
      lVar3 = *(long *)(param_1 + 0x70);
      goto joined_r0x01056b7c;
    }
    iVar2 = readDbPage(plVar12);
    if (iVar2 == 0) {
      (**(code **)(param_1 + 0x100))(plVar12);
      uVar1 = *(ushort *)((long)plVar12 + 0x34);
    }
    else {
      uVar1 = *(ushort *)((long)plVar12 + 0x34);
    }
    if ((uVar1 >> 5 & 1) == 0) {
      sqlite3PcacheRelease(plVar12);
    }
    else {
      lVar7 = plVar12[5];
      lVar3 = plVar12[6];
      lVar4 = plVar12[1];
      lVar9 = *(long *)(lVar7 + 0xc0);
      plVar6 = *(long **)(lVar7 + 0x48);
      lVar11 = *plVar6;
      lVar10 = *(long *)(lVar7 + 0xa8);
      *(int *)(lVar7 + 0x98) = *(int *)(lVar7 + 0x98) + -1;
      pcVar8 = *(code **)(lVar11 + 0x90);
      *(long **)(lVar7 + 0xa8) = plVar12;
      plVar12[4] = lVar10;
      (*pcVar8)(plVar6,lVar9 * (ulong)((int)lVar3 - 1),lVar4);
    }
  }
LAB_01056b78:
  lVar3 = *(long *)(param_1 + 0x70);
joined_r0x01056b7c:
  for (; lVar3 != 0; lVar3 = *(long *)(lVar3 + 0x40)) {
    *(undefined4 *)(lVar3 + 0x18) = 1;
  }
  return iVar2;
}

