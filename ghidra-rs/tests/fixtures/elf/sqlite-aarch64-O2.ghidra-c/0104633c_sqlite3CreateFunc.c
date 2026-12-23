
int sqlite3CreateFunc(long param_1,c_char *param_2,int param_3,uint param_4,undefined8 param_5,
                     long param_6,long param_7,long param_8,long param_9,long param_10,int *param_11
                     )

{
  int iVar1;
  usize uVar2;
  char *pcVar3;
  undefined1 *puVar4;
  long lVar5;
  uint uVar6;
  
  if ((param_2 != (c_char *)0x0) &&
     (((param_6 == 0 || (param_8 == 0)) && ((param_7 != 0) != (param_8 == 0))))) {
    if (((0xffffff7e < param_3 - 0x80U) && ((param_9 == 0) == (param_10 == 0))) &&
       (uVar2 = strlen(param_2), (uVar2 & 0x3fffff00) == 0)) {
      uVar6 = param_4 & 7;
      param_4 = param_4 & 0x380800;
      if (2 < uVar6 - 1) {
        if (uVar6 == 5) {
          iVar1 = sqlite3CreateFunc(param_1,param_2,param_3,param_4 | 1,param_5,param_6,param_7,
                                    param_8,param_9,param_10,param_11);
          if ((iVar1 != 0) ||
             (iVar1 = sqlite3CreateFunc(param_1,param_2,param_3,param_4 | 2,param_5,param_6,param_7,
                                        param_8,param_9,param_10,param_11), iVar1 != 0)) {
            return iVar1;
          }
          uVar6 = 3;
        }
        else if (uVar6 == 4) {
          uVar6 = 2;
        }
        else {
          uVar6 = 1;
        }
      }
      pcVar3 = (char *)sqlite3FindFunction(param_1,param_2,param_3,uVar6,0);
      if (((pcVar3 == (char *)0x0) || ((*(uint *)(pcVar3 + 4) & 3) != uVar6)) ||
         (param_3 != *pcVar3)) {
        if (param_6 == 0 && param_8 == 0) {
          return 0;
        }
      }
      else {
        if (*(int *)(param_1 + 0xd0) != 0) {
          sqlite3ErrorWithMsg(param_1,5,
                              "unable to delete/modify user-function due to active statements");
          return 5;
        }
        for (lVar5 = *(long *)(param_1 + 8); lVar5 != 0; lVar5 = *(long *)(lVar5 + 0x10)) {
          *(ushort *)(lVar5 + 0xce) = *(ushort *)(lVar5 + 0xce) & 0xfffc | 1;
        }
      }
      puVar4 = (undefined1 *)sqlite3FindFunction(param_1,param_2,param_3,uVar6,1);
      if (puVar4 == (undefined1 *)0x0) {
        return 7;
      }
      functionDestroy(param_1,puVar4);
      if (param_11 != (int *)0x0) {
        *param_11 = *param_11 + 1;
      }
      *(int **)(puVar4 + 0x40) = param_11;
      if (param_6 == 0) {
        param_6 = param_7;
      }
      *(long *)(puVar4 + 0x28) = param_9;
      *(long *)(puVar4 + 0x30) = param_10;
      *(long *)(puVar4 + 0x18) = param_6;
      *(long *)(puVar4 + 0x20) = param_8;
      *(undefined8 *)(puVar4 + 8) = param_5;
      *(uint *)(puVar4 + 4) = (*(uint *)(puVar4 + 4) & 3 | param_4) ^ 0x200000;
      *puVar4 = (char)param_3;
      return 0;
    }
  }
  sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x291c8,&DAT_01004379);
  return 0x15;
}

