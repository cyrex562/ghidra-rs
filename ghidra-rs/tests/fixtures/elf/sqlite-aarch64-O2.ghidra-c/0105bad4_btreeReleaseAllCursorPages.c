
void btreeReleaseAllCursorPages(long param_1)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  long *plVar4;
  long lVar5;
  code *pcVar6;
  long lVar7;
  undefined8 uVar8;
  long lVar9;
  long lVar10;
  
  if (-1 < *(char *)(param_1 + 0x54)) {
    if (*(char *)(param_1 + 0x54) != '\0') {
      lVar10 = 0;
      do {
        lVar2 = *(long *)(*(long *)(param_1 + 0x90 + lVar10 * 8) + 0x70);
        if ((*(ushort *)(lVar2 + 0x34) >> 5 & 1) == 0) {
          sqlite3PcacheRelease();
        }
        else {
          lVar5 = *(long *)(lVar2 + 0x28);
          iVar1 = *(int *)(lVar2 + 0x30);
          uVar3 = *(undefined8 *)(lVar2 + 8);
          lVar7 = *(long *)(lVar5 + 0xc0);
          plVar4 = *(long **)(lVar5 + 0x48);
          lVar9 = *plVar4;
          uVar8 = *(undefined8 *)(lVar5 + 0xa8);
          *(int *)(lVar5 + 0x98) = *(int *)(lVar5 + 0x98) + -1;
          pcVar6 = *(code **)(lVar9 + 0x90);
          *(long *)(lVar5 + 0xa8) = lVar2;
          *(undefined8 *)(lVar2 + 0x20) = uVar8;
          (*pcVar6)(plVar4,lVar7 * (ulong)(iVar1 - 1),uVar3);
        }
        lVar10 = lVar10 + 1;
      } while (lVar10 < *(char *)(param_1 + 0x54));
    }
    lVar10 = *(long *)(*(long *)(param_1 + 0x88) + 0x70);
    if ((*(ushort *)(lVar10 + 0x34) >> 5 & 1) == 0) {
      sqlite3PcacheRelease();
    }
    else {
      lVar2 = *(long *)(lVar10 + 0x28);
      iVar1 = *(int *)(lVar10 + 0x30);
      uVar3 = *(undefined8 *)(lVar10 + 8);
      lVar5 = *(long *)(lVar2 + 0xc0);
      plVar4 = *(long **)(lVar2 + 0x48);
      lVar7 = *plVar4;
      uVar8 = *(undefined8 *)(lVar2 + 0xa8);
      *(int *)(lVar2 + 0x98) = *(int *)(lVar2 + 0x98) + -1;
      pcVar6 = *(code **)(lVar7 + 0x90);
      *(long *)(lVar2 + 0xa8) = lVar10;
      *(undefined8 *)(lVar10 + 0x20) = uVar8;
      (*pcVar6)(plVar4,lVar5 * (ulong)(iVar1 - 1),uVar3);
    }
    *(undefined1 *)(param_1 + 0x54) = 0xff;
  }
  return;
}

