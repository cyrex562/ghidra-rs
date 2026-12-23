
void FUN_14002d050(longlong param_1)

{
  undefined8 *puVar1;
  longlong lVar2;
  longlong lVar3;
  
  if (-1 < *(char *)(param_1 + 0x54)) {
    if (*(char *)(param_1 + 0x54) != '\0') {
      lVar3 = 0;
      do {
        puVar1 = *(undefined8 **)(*(longlong *)(param_1 + 0x90 + lVar3 * 8) + 0x70);
        if ((*(byte *)((longlong)puVar1 + 0x34) & 0x20) == 0) {
          FUN_1400208a0(puVar1);
        }
        else {
          lVar2 = puVar1[5];
          *(int *)(lVar2 + 0x98) = *(int *)(lVar2 + 0x98) + -1;
          puVar1[4] = *(undefined8 *)(lVar2 + 0xa8);
          *(undefined8 **)(lVar2 + 0xa8) = puVar1;
          (**(code **)(**(longlong **)(lVar2 + 0x48) + 0x90))
                    (*(longlong **)(lVar2 + 0x48),
                     (ulonglong)(*(int *)(puVar1 + 6) - 1) * *(longlong *)(lVar2 + 0xc0),puVar1[1]);
        }
        lVar3 = lVar3 + 1;
      } while (lVar3 < *(char *)(param_1 + 0x54));
    }
    puVar1 = *(undefined8 **)(*(longlong *)(param_1 + 0x88) + 0x70);
    if ((*(byte *)((longlong)puVar1 + 0x34) & 0x20) == 0) {
      FUN_1400208a0(puVar1);
    }
    else {
      lVar3 = puVar1[5];
      *(int *)(lVar3 + 0x98) = *(int *)(lVar3 + 0x98) + -1;
      puVar1[4] = *(undefined8 *)(lVar3 + 0xa8);
      *(undefined8 **)(lVar3 + 0xa8) = puVar1;
      (**(code **)(**(longlong **)(lVar3 + 0x48) + 0x90))
                (*(longlong **)(lVar3 + 0x48),
                 (ulonglong)(*(int *)(puVar1 + 6) - 1) * *(longlong *)(lVar3 + 0xc0),puVar1[1]);
    }
    *(undefined1 *)(param_1 + 0x54) = 0xff;
  }
  return;
}

