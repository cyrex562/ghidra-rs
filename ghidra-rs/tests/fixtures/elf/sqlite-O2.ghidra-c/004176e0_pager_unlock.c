
void pager_unlock(long param_1)

{
  undefined8 uVar1;
  int iVar2;
  ulong uVar3;
  long lVar4;
  undefined8 *puVar5;
  long *plVar6;
  bool bVar7;
  
  lVar4 = *(long *)(param_1 + 0x40);
  if (lVar4 != 0) {
    if (*(int *)(lVar4 + 8) != 0) {
      puVar5 = (undefined8 *)(lVar4 + 0x10);
      do {
        uVar1 = *puVar5;
        puVar5 = puVar5 + 1;
        sqlite3BitvecDestroy(uVar1);
      } while (puVar5 != (undefined8 *)(lVar4 + 0x200));
    }
    sqlite3_free(lVar4);
  }
  *(undefined8 *)(param_1 + 0x40) = 0;
  releaseAllSavepoints(param_1);
  if (*(long *)(param_1 + 0x120) == 0) {
    if (*(char *)(param_1 + 8) == '\0') {
      if (**(long **)(param_1 + 0x48) == 0) {
        plVar6 = *(long **)(param_1 + 0x50);
        lVar4 = *plVar6;
        if (lVar4 != 0) {
LAB_0041780f:
          (**(code **)(lVar4 + 8))(plVar6);
          *plVar6 = 0;
          goto LAB_0041781c;
        }
LAB_004178fb:
        *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
      }
      else {
        uVar3 = (**(code **)(**(long **)(param_1 + 0x48) + 0x60))();
        if (((uVar3 & 0x800) == 0) || ((*(byte *)(param_1 + 9) & 5) != 1)) {
          plVar6 = *(long **)(param_1 + 0x50);
          lVar4 = *plVar6;
          if (lVar4 != 0) goto LAB_0041780f;
        }
LAB_0041781c:
        lVar4 = **(long **)(param_1 + 0x48);
        if (lVar4 == 0) goto LAB_004178fb;
        if (*(char *)(param_1 + 0x11) == '\0') {
          iVar2 = (**(code **)(lVar4 + 0x40))(*(long **)(param_1 + 0x48),0);
          if (*(char *)(param_1 + 0x16) != '\x05') {
            *(undefined1 *)(param_1 + 0x16) = 0;
          }
          *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
          if ((iVar2 != 0) && (*(char *)(param_1 + 0x15) == '\x06')) {
            *(undefined1 *)(param_1 + 0x16) = 5;
          }
        }
        else if (*(char *)(param_1 + 0x16) == '\x05') {
          *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
        }
        else {
          *(undefined1 *)(param_1 + 0x16) = 0;
          *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
        }
      }
      *(undefined1 *)(param_1 + 0x15) = 0;
    }
  }
  else {
    sqlite3WalEndReadTransaction();
    *(undefined1 *)(param_1 + 0x15) = 0;
  }
  if (*(int *)(param_1 + 0x30) != 0) {
    if (*(char *)(param_1 + 0x10) == '\0') {
      *(int *)(param_1 + 0x84) = *(int *)(param_1 + 0x84) + 1;
      for (lVar4 = *(long *)(param_1 + 0x70); lVar4 != 0; lVar4 = *(long *)(lVar4 + 0x40)) {
        *(undefined4 *)(lVar4 + 0x18) = 1;
      }
      sqlite3PcacheTruncate(*(undefined8 *)(param_1 + 0x118),0);
      *(undefined1 *)(param_1 + 0x17) = 0;
      bVar7 = false;
    }
    else {
      bVar7 = **(long **)(param_1 + 0x50) == 0;
    }
    *(bool *)(param_1 + 0x15) = bVar7;
    if (*(char *)(param_1 + 0x1b) == '\0') {
      *(undefined4 *)(param_1 + 0x30) = 0;
    }
    else {
      (**(code **)(**(long **)(param_1 + 0x48) + 0x90))(*(long **)(param_1 + 0x48),0,0);
      *(undefined4 *)(param_1 + 0x30) = 0;
      if (*(char *)(param_1 + 0x1b) != '\0') {
        *(code **)(param_1 + 0x108) = getPageMMap;
        goto LAB_00417783;
      }
    }
    *(code **)(param_1 + 0x108) = getPageNormal;
  }
LAB_00417783:
  *(undefined1 *)(param_1 + 0x18) = 0;
  *(undefined1 (*) [16])(param_1 + 0x60) = (undefined1  [16])0x0;
  return;
}

