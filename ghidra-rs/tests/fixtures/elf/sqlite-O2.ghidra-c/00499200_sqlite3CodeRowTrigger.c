
void sqlite3CodeRowTrigger
               (long param_1,long param_2,uint param_3,undefined8 param_4,uint param_5,
               undefined8 param_6,undefined4 param_7,undefined4 param_8,undefined4 param_9)

{
  int iVar1;
  
  if (param_2 == 0) {
    return;
  }
  do {
    if (((*(byte *)(param_2 + 0x10) == param_3) ||
        ((*(char *)(param_2 + 0x12) != '\0' && *(byte *)(param_2 + 0x10) == 0x7e &&
         (param_3 == 0x80)))) && (*(byte *)(param_2 + 0x11) == param_5)) {
      iVar1 = checkColumnOverlap(*(undefined8 *)(param_2 + 0x20),param_4);
      if (iVar1 != 0) {
        if (*(char *)(param_2 + 0x12) == '\0') {
          sqlite3CodeRowTriggerDirect(param_1,param_2,param_6,param_7,param_8,param_9);
        }
        else if (*(long *)(param_1 + 0xa0) == 0) {
          codeReturningTrigger(param_1,param_2,param_6,param_7);
        }
      }
    }
    param_2 = *(long *)(param_2 + 0x40);
  } while (param_2 != 0);
  return;
}

