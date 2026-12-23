
void FUN_1400745f0(longlong *param_1,int param_2,int param_3,char param_4,undefined8 param_5)

{
  int iVar1;
  undefined8 *puVar2;
  longlong lVar3;
  longlong *plVar4;
  
  plVar4 = (longlong *)param_1[0x14];
  if ((longlong *)param_1[0x14] == (longlong *)0x0) {
    plVar4 = param_1;
  }
  iVar1 = (int)plVar4[0x11];
  puVar2 = (undefined8 *)plVar4[0x12];
  if (0 < (longlong)iVar1) {
    lVar3 = 0;
    do {
      if ((*(int *)((longlong)puVar2 + lVar3) == param_2) &&
         (*(int *)((longlong)puVar2 + lVar3 + 4) == param_3)) {
        *(bool *)((longlong)puVar2 + lVar3 + 8) =
             param_4 != '\0' || *(char *)((longlong)puVar2 + lVar3 + 8) != '\0';
        return;
      }
      lVar3 = lVar3 + 0x18;
    } while ((longlong)iVar1 * 0x18 != lVar3);
  }
  puVar2 = FUN_140032fe0(*plVar4,puVar2,(longlong)(iVar1 * 0x18 + 0x18));
  plVar4[0x12] = (longlong)puVar2;
  if (puVar2 == (undefined8 *)0x0) {
    *(undefined4 *)(plVar4 + 0x11) = 0;
    lVar3 = *plVar4;
    if ((*(char *)(lVar3 + 99) == '\0') && (*(char *)(lVar3 + 100) == '\0')) {
      *(undefined1 *)(lVar3 + 99) = 1;
      if (0 < *(int *)(lVar3 + 0xe4)) {
        *(undefined4 *)(lVar3 + 0x198) = 1;
      }
      *(int *)(lVar3 + 0x1a0) = *(int *)(lVar3 + 0x1a0) + 1;
      *(undefined2 *)(lVar3 + 0x1a4) = 0;
      if (*(longlong *)(lVar3 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(lVar3 + 0x160) + 0x18) = 7;
      }
    }
  }
  else {
    lVar3 = (longlong)(int)plVar4[0x11];
    *(int *)(plVar4 + 0x11) = (int)plVar4[0x11] + 1;
    *(int *)(puVar2 + lVar3 * 3) = param_2;
    *(int *)((longlong)puVar2 + lVar3 * 0x18 + 4) = param_3;
    *(char *)(puVar2 + lVar3 * 3 + 1) = param_4;
    puVar2[lVar3 * 3 + 2] = param_5;
  }
  return;
}

