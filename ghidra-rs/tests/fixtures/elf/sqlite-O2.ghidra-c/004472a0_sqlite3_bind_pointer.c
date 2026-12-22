
ulong sqlite3_bind_pointer(long param_1,int param_2,undefined8 param_3,char *param_4,code *param_5)

{
  ulong uVar1;
  undefined8 *puVar2;
  
  uVar1 = vdbeUnbind();
  if ((int)uVar1 == 0) {
    puVar2 = (undefined8 *)(((long)param_2 + -1) * 0x38 + *(long *)(param_1 + 0x88));
    if (param_4 == (char *)0x0) {
      param_4 = "";
    }
    puVar2[2] = param_3;
    *(undefined2 *)(puVar2 + 1) = 0x8601;
    if (param_5 == (code *)0x0) {
      param_5 = sqlite3NoopDestructor;
    }
    *puVar2 = param_4;
    *(undefined1 *)((long)puVar2 + 0xb) = 0x70;
    puVar2[6] = param_5;
  }
  else if (param_5 != (code *)0x0) {
    (*param_5)(param_3);
    return uVar1 & 0xffffffff;
  }
  return uVar1;
}

