
void FUN_1400014a0(longlong *param_1)

{
  code *pcVar1;
  void *_Memory;
  void *pvVar2;
  undefined1 *puVar3;
  undefined1 *puVar4;
  undefined1 auStack_28 [8];
  undefined1 auStack_20 [24];
  
  puVar3 = auStack_28;
  puVar4 = auStack_28;
  pvVar2 = (void *)*param_1;
  if (pvVar2 == (void *)0x0) {
    return;
  }
  _Memory = pvVar2;
  if (0xfff < (ulonglong)((param_1[2] - (longlong)pvVar2 >> 2) * 4)) {
    _Memory = *(void **)((longlong)pvVar2 + -8);
    pvVar2 = (void *)((longlong)pvVar2 + (-8 - (longlong)_Memory));
    if (pvVar2 < (void *)0x20) goto LAB_1400014ed;
    pcVar1 = (code *)swi(0x29);
    (*pcVar1)(5);
    puVar3 = auStack_20;
    _Memory = pvVar2;
  }
  puVar4 = puVar3;
LAB_1400014ed:
  *(undefined8 *)(puVar4 + -8) = 0x1400014f5;
  free(_Memory);
  *param_1 = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  return;
}

