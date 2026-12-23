
void sqlite3_result_pointer(undefined8 *param_1,long param_2,char *param_3,code *param_4)

{
  char *pcVar1;
  code *pcVar2;
  long *plVar3;
  
  plVar3 = (long *)*param_1;
  if (((*(ushort *)(plVar3 + 1) & 0x2400) != 0) || ((int)plVar3[4] != 0)) {
    vdbeMemClear(plVar3);
  }
  pcVar1 = "";
  if (param_3 != (char *)0x0) {
    pcVar1 = param_3;
  }
  *plVar3 = (long)pcVar1;
  *(undefined2 *)(plVar3 + 1) = 0x8601;
  pcVar2 = sqlite3NoopDestructor;
  if (param_4 != (code *)0x0) {
    pcVar2 = param_4;
  }
  plVar3[2] = param_2;
  *(undefined1 *)((long)plVar3 + 0xb) = 0x70;
  plVar3[6] = (long)pcVar2;
  return;
}

