
void FUN_1400c6ff0(undefined8 *param_1)

{
  longlong *plVar1;
  
  plVar1 = (longlong *)*param_1;
  if ((*(byte *)((longlong)plVar1 + 9) & 0x24) == 0) {
    *plVar1 = *(longlong *)(plVar1[5] + 0x78);
    *(undefined2 *)(plVar1 + 1) = 4;
    return;
  }
  FUN_140034420(plVar1,*(longlong *)(plVar1[5] + 0x78));
  return;
}

