
ulong sqlite3_bind_pointer(long param_1,int param_2,undefined8 param_3,char *param_4,code *param_5)

{
  char *pcVar1;
  code *pcVar2;
  ulong uVar3;
  long lVar4;
  
  uVar3 = vdbeUnbind();
  if ((int)uVar3 == 0) {
    lVar4 = *(long *)(param_1 + 0x88) + (long)param_2 * 0x38;
    pcVar1 = "";
    if (param_4 != (char *)0x0) {
      pcVar1 = param_4;
    }
    *(char **)(lVar4 + -0x38) = pcVar1;
    *(undefined2 *)(lVar4 + -0x30) = 0x8601;
    pcVar2 = sqlite3NoopDestructor;
    if (param_5 != (code *)0x0) {
      pcVar2 = param_5;
    }
    *(undefined8 *)(lVar4 + -0x28) = param_3;
    *(undefined1 *)(lVar4 + -0x2d) = 0x70;
    *(code **)(lVar4 + -8) = pcVar2;
  }
  else if (param_5 != (code *)0x0) {
    uVar3 = uVar3 & 0xffffffff;
    (*param_5)(param_3);
  }
  return uVar3;
}

