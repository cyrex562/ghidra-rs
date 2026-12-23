
void FUN_14002b730(longlong param_1)

{
  char cVar1;
  longlong *plVar2;
  
  plVar2 = (longlong *)(*(undefined8 **)(param_1 + 0x70))[5];
  FUN_1400208a0(*(undefined8 **)(param_1 + 0x70));
  if (*(int *)(plVar2[0x23] + 0x18) != 0) {
    return;
  }
  cVar1 = *(char *)((longlong)plVar2 + 0x15);
  if (cVar1 != '\0') {
    if (cVar1 == '\x01') {
      if ((char)plVar2[1] == '\0') {
        FUN_140026790(plVar2,0,0);
      }
    }
    else if (cVar1 != '\x06') {
      if (DAT_14011ea70 != (code *)0x0) {
        (*DAT_14011ea70)();
      }
      FUN_140026690(plVar2);
      if (DAT_14011ea78 != (code *)0x0) {
        (*DAT_14011ea78)();
      }
    }
  }
  FUN_140026d50((longlong)plVar2);
  return;
}

