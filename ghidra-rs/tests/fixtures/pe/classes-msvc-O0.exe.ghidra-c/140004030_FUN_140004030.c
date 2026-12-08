
void FUN_140004030(longlong *param_1,longlong *param_2)

{
  code *pcVar1;
  ulonglong *puVar2;
  ulonglong local_28;
  longlong local_20;
  longlong local_18;
  undefined8 local_10;
  
  puVar2 = &local_28;
  *param_2 = *param_2 + 0x27;
  local_18 = *param_1;
  local_20 = *(longlong *)(*param_1 + -8);
  local_10 = 8;
  local_28 = *param_1 - local_20;
  if ((local_28 < 8) || (0x27 < local_28)) {
    pcVar1 = (code *)swi(0x29);
    (*pcVar1)(5);
    puVar2 = (ulonglong *)&local_20;
  }
  **(undefined8 **)((longlong)puVar2 + 0x30) = *(undefined8 *)((longlong)puVar2 + 8);
  return;
}

