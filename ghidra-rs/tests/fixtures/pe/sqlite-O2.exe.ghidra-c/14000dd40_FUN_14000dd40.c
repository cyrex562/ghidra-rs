
void FUN_14000dd40(undefined8 *param_1,longlong param_2,undefined1 *param_3,undefined *param_4)

{
  longlong *plVar1;
  undefined1 *puVar2;
  code *pcVar3;
  
  plVar1 = (longlong *)*param_1;
  if (((*(byte *)((longlong)plVar1 + 9) & 0x24) != 0) || ((int)plVar1[4] != 0)) {
    FUN_140032b50(plVar1);
  }
  puVar2 = &DAT_1400fd294;
  if (param_3 != (undefined1 *)0x0) {
    puVar2 = param_3;
  }
  *plVar1 = (longlong)puVar2;
  plVar1[2] = param_2;
  *(undefined2 *)(plVar1 + 1) = 0x8601;
  *(undefined1 *)((longlong)plVar1 + 0xb) = 0x70;
  pcVar3 = FUN_140034460;
  if (param_4 != (undefined *)0x0) {
    pcVar3 = (code *)param_4;
  }
  plVar1[6] = (longlong)pcVar3;
  return;
}

