
void FUN_140001430(longlong *param_1)

{
  code *pcVar1;
  void *pvVar2;
  undefined1 *puVar3;
  undefined1 *puVar4;
  void *_Memory;
  undefined1 auStack_28 [8];
  undefined1 auStack_20 [24];
  
  puVar3 = auStack_28;
  puVar4 = auStack_28;
  if ((ulonglong)param_1[3] < 0x10) goto LAB_14000147c;
  pvVar2 = (void *)*param_1;
  if (param_1[3] + 1U < 0x1000) {
LAB_140001471:
    puVar4 = puVar3;
    _Memory = pvVar2;
  }
  else {
    _Memory = *(void **)((longlong)pvVar2 + -8);
    if (0x1f < (ulonglong)((longlong)pvVar2 + (-8 - (longlong)_Memory))) {
      pcVar1 = (code *)swi(0x29);
      pvVar2 = (void *)(*pcVar1)(5);
      puVar3 = auStack_20;
      goto LAB_140001471;
    }
  }
  *(undefined8 *)(puVar4 + -8) = 0x14000147c;
  free(_Memory);
LAB_14000147c:
  param_1[2] = 0;
  param_1[3] = 0xf;
  *(undefined1 *)param_1 = 0;
  return;
}

