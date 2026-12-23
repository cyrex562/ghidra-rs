
void pager_unlock(long param_1)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  code *pcVar4;
  long lVar5;
  long *plVar6;
  
  sqlite3BitvecDestroy(*(undefined8 *)(param_1 + 0x40));
  *(undefined8 *)(param_1 + 0x40) = 0;
  releaseAllSavepoints(param_1);
  lVar5 = *(long *)(param_1 + 0x120);
  if (lVar5 == 0) {
    if (*(char *)(param_1 + 8) == '\0') {
      if (((**(long **)(param_1 + 0x48) == 0) ||
          (uVar2 = (**(code **)(**(long **)(param_1 + 0x48) + 0x60))(), (uVar2 >> 0xb & 1) == 0)) ||
         ((*(byte *)(param_1 + 9) & 5) != 1)) {
        plVar6 = *(long **)(param_1 + 0x50);
        if (*plVar6 != 0) {
          (**(code **)(*plVar6 + 8))(plVar6);
          *plVar6 = 0;
        }
      }
      lVar5 = **(long **)(param_1 + 0x48);
      if (lVar5 == 0) {
        *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
      }
      else {
        if (*(char *)(param_1 + 0x11) == '\0') {
          iVar3 = (**(code **)(lVar5 + 0x40))(*(long **)(param_1 + 0x48),0);
          bVar1 = iVar3 == 0;
        }
        else {
          bVar1 = true;
        }
        if (*(char *)(param_1 + 0x16) != '\x05') {
          *(undefined1 *)(param_1 + 0x16) = 0;
        }
        *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
        if ((!bVar1) && (*(char *)(param_1 + 0x15) == '\x06')) {
          *(undefined1 *)(param_1 + 0x16) = 5;
        }
      }
      goto LAB_01055260;
    }
  }
  else {
    if (*(char *)(lVar5 + 0x40) != '\0') {
      if (*(char *)(lVar5 + 0x3f) == '\0') {
        (**(code **)(**(long **)(lVar5 + 8) + 0x70))(*(long **)(lVar5 + 8),0,1,9);
      }
      *(undefined1 *)(lVar5 + 0x40) = 0;
      *(undefined4 *)(lVar5 + 0x7c) = 0;
      *(undefined1 *)(lVar5 + 0x43) = 0;
    }
    if (-1 < (short)*(ushort *)(lVar5 + 0x3c)) {
      if (*(char *)(lVar5 + 0x3f) == '\0') {
        (**(code **)(**(long **)(lVar5 + 8) + 0x70))
                  (*(long **)(lVar5 + 8),*(ushort *)(lVar5 + 0x3c) + 3,1,5);
      }
      *(undefined2 *)(lVar5 + 0x3c) = 0xffff;
    }
LAB_01055260:
    *(undefined1 *)(param_1 + 0x15) = 0;
  }
  if (*(int *)(param_1 + 0x30) == 0) goto LAB_01055320;
  if (*(char *)(param_1 + 0x10) == '\0') {
    lVar5 = *(long *)(param_1 + 0x70);
    *(int *)(param_1 + 0x84) = *(int *)(param_1 + 0x84) + 1;
    for (; lVar5 != 0; lVar5 = *(long *)(lVar5 + 0x40)) {
      *(undefined4 *)(lVar5 + 0x18) = 1;
    }
    sqlite3PcacheTruncate(*(undefined8 *)(param_1 + 0x118),0);
    bVar1 = false;
    *(undefined1 *)(param_1 + 0x17) = 0;
  }
  else {
    bVar1 = **(long **)(param_1 + 0x50) == 0;
  }
  *(bool *)(param_1 + 0x15) = bVar1;
  if (*(char *)(param_1 + 0x1b) == '\0') {
    *(undefined4 *)(param_1 + 0x30) = 0;
LAB_01055314:
    pcVar4 = getPageNormal;
  }
  else {
    (**(code **)(**(long **)(param_1 + 0x48) + 0x90))(*(long **)(param_1 + 0x48),0,0);
    *(undefined4 *)(param_1 + 0x30) = 0;
    if (*(char *)(param_1 + 0x1b) == '\0') goto LAB_01055314;
    pcVar4 = getPageMMap;
  }
  *(code **)(param_1 + 0x108) = pcVar4;
LAB_01055320:
  *(undefined1 *)(param_1 + 0x18) = 0;
  *(undefined8 *)(param_1 + 0x60) = 0;
  *(undefined8 *)(param_1 + 0x68) = 0;
  return;
}

