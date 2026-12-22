
uint sqlite3CreateFunc(long param_1,char *param_2,int param_3,uint param_4,undefined8 param_5,
                      long param_6,long param_7,long param_8,long param_9,long param_10,
                      int *param_11)

{
  int *piVar1;
  long lVar2;
  size_t sVar3;
  char *pcVar4;
  undefined1 *puVar5;
  uint uVar6;
  uint uVar7;
  
  if (((param_2 != (char *)0x0) &&
      (((param_6 == 0 || (param_8 == 0)) && ((param_8 == 0) == (param_7 == 0))))) &&
     (((param_9 == 0) == (param_10 == 0) && (param_3 + 1U < 0x81)))) {
    sVar3 = strlen(param_2);
    if ((sVar3 & 0x3fffff00) == 0) {
      uVar6 = param_4 & 7;
      param_4 = param_4 & 0x380800;
      if (uVar6 == 4) {
        uVar6 = 2;
      }
      else if (uVar6 < 5) {
        if (2 < uVar6 - 1) {
          uVar6 = 1;
        }
      }
      else if (uVar6 == 5) {
        uVar6 = sqlite3CreateFunc(param_1,param_2,param_3,param_4 ^ 1,param_5,param_6,param_7,
                                  param_8,param_9,param_10,param_11);
        if ((uVar6 != 0) ||
           (uVar6 = sqlite3CreateFunc(param_1,param_2,param_3,param_4 ^ 2,param_5,param_6,param_7,
                                      param_8,param_9,param_10,param_11), uVar6 != 0)) {
          return uVar6;
        }
        uVar6 = 3;
      }
      else {
        uVar6 = 1;
      }
      uVar7 = (uint)sVar3 & 0x3fffff00;
      pcVar4 = (char *)sqlite3FindFunction(param_1);
      if (((pcVar4 == (char *)0x0) || ((*(uint *)(pcVar4 + 4) & 3) != uVar6)) ||
         (*pcVar4 != param_3)) {
        if (param_6 == 0 && param_8 == 0) {
          return uVar7;
        }
      }
      else {
        if (*(int *)(param_1 + 0xd0) != 0) {
          sqlite3ErrorWithMsg(param_1,5,
                              "unable to delete/modify user-function due to active statements");
          return 5;
        }
        for (lVar2 = *(long *)(param_1 + 8); lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x10)) {
          *(byte *)(lVar2 + 0xce) = *(byte *)(lVar2 + 0xce) & 0xfc | 1;
        }
      }
      puVar5 = (undefined1 *)sqlite3FindFunction(param_1,param_2,param_3,uVar6,1);
      if (puVar5 == (undefined1 *)0x0) {
        return 7;
      }
      piVar1 = *(int **)(puVar5 + 0x40);
      if ((piVar1 != (int *)0x0) && (*piVar1 = *piVar1 + -1, *piVar1 == 0)) {
        (**(code **)(piVar1 + 2))(*(undefined8 *)(piVar1 + 4));
        sqlite3DbFreeNN(param_1,piVar1);
      }
      if (param_11 != (int *)0x0) {
        *param_11 = *param_11 + 1;
      }
      *(undefined8 *)(puVar5 + 8) = param_5;
      *puVar5 = (char)param_3;
      *(int **)(puVar5 + 0x40) = param_11;
      if (param_6 == 0) {
        param_6 = param_7;
      }
      *(long *)(puVar5 + 0x20) = param_8;
      *(uint *)(puVar5 + 4) = param_4 ^ 0x200000 | *(uint *)(puVar5 + 4) & 3;
      *(long *)(puVar5 + 0x28) = param_9;
      *(long *)(puVar5 + 0x18) = param_6;
      *(long *)(puVar5 + 0x30) = param_10;
      return uVar7;
    }
  }
  sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x291c8,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  return 0x15;
}

