
uint sqlite3TriggerColmask
               (undefined8 param_1,long param_2,long param_3,int param_4,byte param_5,
               undefined8 param_6,undefined4 param_7)

{
  int iVar1;
  long lVar2;
  uint uVar3;
  
  if (param_2 == 0) {
    uVar3 = 0;
  }
  else {
    uVar3 = 0;
    do {
      while ((((uint)*(byte *)(param_2 + 0x10) == 0x80 - (param_3 == 0) &&
              ((*(byte *)(param_2 + 0x11) & param_5) != 0)) &&
             (iVar1 = checkColumnOverlap(*(undefined8 *)(param_2 + 0x20),param_3), iVar1 != 0))) {
        if (*(char *)(param_2 + 0x12) == '\0') {
          lVar2 = getRowTrigger(param_1,param_2,param_6,param_7);
          if (lVar2 != 0) {
            uVar3 = uVar3 | *(uint *)(lVar2 + 0x1c + (long)param_4 * 4);
          }
          break;
        }
        param_2 = *(long *)(param_2 + 0x40);
        uVar3 = 0xffffffff;
        if (param_2 == 0) {
          return 0xffffffff;
        }
      }
      param_2 = *(long *)(param_2 + 0x40);
    } while (param_2 != 0);
  }
  return uVar3;
}

