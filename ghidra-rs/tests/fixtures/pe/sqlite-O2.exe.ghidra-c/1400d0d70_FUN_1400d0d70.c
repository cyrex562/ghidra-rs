
void FUN_1400d0d70(longlong *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  uint uVar1;
  undefined1 (*pauVar2) [16];
  undefined8 *puVar3;
  char *pcVar4;
  longlong *plVar5;
  longlong lVar6;
  
  pcVar4 = "MATCH";
  plVar5 = (longlong *)0x2;
  lVar6 = CONCAT71((int7)((ulonglong)param_4 >> 8),1);
  pauVar2 = FUN_140018730((longlong)param_1,(byte *)"MATCH",2,(uint)lVar6,'\0');
  if (pauVar2 == (undefined1 (*) [16])0x0) {
    puVar3 = FUN_140005e30((undefined1 (*) [16])"MATCH",(double)pcVar4,plVar5,lVar6);
    if ((puVar3 != (undefined8 *)0x0) &&
       (uVar1 = FUN_140017f70(param_1,(byte *)"MATCH",2,1,puVar3,0x140018c20,0,0,0,0,FUN_140002d50),
       uVar1 != 7)) {
      return;
    }
    if ((*(char *)((longlong)param_1 + 99) == '\0') && (*(char *)((longlong)param_1 + 100) == '\0'))
    {
      *(undefined1 *)((longlong)param_1 + 99) = 1;
      if (0 < *(int *)((longlong)param_1 + 0xe4)) {
        *(undefined4 *)(param_1 + 0x33) = 1;
      }
      *(int *)(param_1 + 0x34) = (int)param_1[0x34] + 1;
      *(undefined2 *)((longlong)param_1 + 0x1a4) = 0;
      if (param_1[0x2c] != 0) {
        *(undefined4 *)(param_1[0x2c] + 0x18) = 7;
      }
    }
  }
  return;
}

