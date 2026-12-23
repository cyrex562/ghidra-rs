
void callFinaliser(long param_1,ulong param_2)

{
  int iVar1;
  code *pcVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  long lVar5;
  long lVar6;
  
  puVar4 = *(undefined8 **)(param_1 + 0x238);
  if (puVar4 == (undefined8 *)0x0) {
    return;
  }
  *(undefined8 *)(param_1 + 0x238) = 0;
  if (0 < *(int *)(param_1 + 0x214)) {
    lVar6 = 0;
    do {
      lVar5 = puVar4[lVar6];
      if ((*(long **)(lVar5 + 0x10) != (long *)0x0) &&
         (pcVar2 = *(code **)(**(long **)(lVar5 + 0x10) + (param_2 & 0xffffffff)),
         pcVar2 != (code *)0x0)) {
        (*pcVar2)();
      }
      *(undefined4 *)(lVar5 + 0x20) = 0;
      sqlite3VtabUnlock(lVar5);
      lVar6 = lVar6 + 1;
    } while (lVar6 < *(int *)(param_1 + 0x214));
  }
  if (*(long *)(param_1 + 0x2f8) != 0) {
    measureAllocationSize(param_1,puVar4);
    goto LAB_01061418;
  }
  if (puVar4 < *(undefined8 **)(param_1 + 0x1e8)) {
    if (puVar4 < *(undefined8 **)(param_1 + 0x1d8)) {
      if (puVar4 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_010613b0;
      uVar3 = *(undefined8 *)(param_1 + 0x1c0);
      *(undefined8 **)(param_1 + 0x1c0) = puVar4;
    }
    else {
      uVar3 = *(undefined8 *)(param_1 + 0x1d0);
      *(undefined8 **)(param_1 + 0x1d0) = puVar4;
    }
    *puVar4 = uVar3;
  }
  else {
LAB_010613b0:
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(puVar4);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar4);
  }
LAB_01061418:
  *(undefined4 *)(param_1 + 0x214) = 0;
  return;
}

