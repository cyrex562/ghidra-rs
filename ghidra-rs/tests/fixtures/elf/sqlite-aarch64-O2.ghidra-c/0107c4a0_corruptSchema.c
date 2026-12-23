
void corruptSchema(long *param_1,undefined8 *param_2,char *param_3)

{
  undefined4 uVar1;
  undefined *puVar2;
  undefined8 uVar3;
  long lVar4;
  undefined4 uVar5;
  
  lVar4 = *param_1;
  if (*(char *)(lVar4 + 99) == '\0') {
    if (*(long *)param_1[1] != 0) {
      return;
    }
    if ((int)((ulong)*(uint *)(param_1 + 3) & 3) == 0) {
      if ((*(byte *)(lVar4 + 0x30) & 1) == 0) {
        puVar2 = &DAT_01007bec;
        if ((undefined *)param_2[1] != (undefined *)0x0) {
          puVar2 = (undefined *)param_2[1];
        }
        uVar3 = sqlite3MPrintf(lVar4,"malformed database schema (%s)",puVar2);
        if ((param_3 != (char *)0x0) && (*param_3 != '\0')) {
          uVar3 = sqlite3MPrintf(lVar4,"%z - %s",uVar3,param_3);
        }
        uVar1 = 0x20499;
        *(undefined8 *)param_1[1] = uVar3;
      }
      else {
        uVar1 = 0x20492;
      }
      uVar5 = 0xb;
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar1,&DAT_01004379);
    }
    else {
      uVar3 = sqlite3MPrintf(lVar4,"error in %s %s after %s: %s",*param_2,param_2[1],
                             (&PTR_s_NULL_010049a3_4_01106f70)[(ulong)*(uint *)(param_1 + 3) & 3],
                             param_3);
      uVar5 = 1;
      *(undefined8 *)param_1[1] = uVar3;
    }
  }
  else {
    uVar5 = 7;
  }
  *(undefined4 *)((long)param_1 + 0x14) = uVar5;
  return;
}

