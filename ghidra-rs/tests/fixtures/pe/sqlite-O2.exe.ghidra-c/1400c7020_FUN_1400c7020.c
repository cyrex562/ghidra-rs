
void FUN_1400c7020(undefined8 *param_1)

{
  longlong *plVar1;
  
  plVar1 = (longlong *)*param_1;
  if ((*(byte *)((longlong)plVar1 + 9) & 0x24) == 0) {
    *plVar1 = *(longlong *)(plVar1[5] + 0x80);
    *(undefined2 *)(plVar1 + 1) = 4;
    return;
  }
  FUN_140034420(plVar1,*(longlong *)(plVar1[5] + 0x80));
  return;
}

