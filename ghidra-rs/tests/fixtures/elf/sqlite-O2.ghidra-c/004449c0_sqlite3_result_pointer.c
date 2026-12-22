
void sqlite3_result_pointer(long *param_1,undefined8 param_2,char *param_3,code *param_4)

{
  undefined8 *puVar1;
  
  puVar1 = (undefined8 *)*param_1;
  if (((*(byte *)((long)puVar1 + 9) & 0x24) != 0) || (*(int *)(puVar1 + 4) != 0)) {
    vdbeMemClear(puVar1);
  }
  puVar1[2] = param_2;
  if (param_3 == (char *)0x0) {
    param_3 = "";
  }
  *(undefined1 *)((long)puVar1 + 0xb) = 0x70;
  *(undefined2 *)(puVar1 + 1) = 0x8601;
  if (param_4 == (code *)0x0) {
    param_4 = sqlite3NoopDestructor;
  }
  *puVar1 = param_3;
  puVar1[6] = param_4;
  return;
}

