
undefined8 *
sqlite3VtabOverloadFunction(long param_1,undefined8 *param_2,undefined4 param_3,char *param_4)

{
  long lVar1;
  long *plVar2;
  undefined8 uVar3;
  char *__s;
  code *pcVar4;
  int iVar5;
  size_t sVar6;
  undefined8 *puVar7;
  long in_FS_OFFSET;
  undefined8 local_20;
  undefined8 local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_20 = 0;
  local_18 = 0;
  if ((((param_4 != (char *)0x0) && (*param_4 == -0x5a)) &&
      (lVar1 = *(long *)(param_4 + 0x40), lVar1 != 0)) && (*(char *)(lVar1 + 0x3f) == '\x01')) {
    plVar2 = *(long **)(lVar1 + 0x50);
    while( true ) {
      if (plVar2 == (long *)0x0) {
                    /* WARNING: Does not return */
        pcVar4 = (code *)invalidInstructionException();
        (*pcVar4)();
      }
      if (param_1 == *plVar2) break;
      plVar2 = (long *)plVar2[5];
    }
    pcVar4 = *(code **)(*(long *)plVar2[2] + 0x90);
    if ((pcVar4 != (code *)0x0) &&
       (iVar5 = (*pcVar4)((long *)plVar2[2],param_3,param_2[7],&local_20,&local_18), iVar5 != 0)) {
      if ((char *)param_2[7] == (char *)0x0) {
        iVar5 = 0x49;
      }
      else {
        sVar6 = strlen((char *)param_2[7]);
        iVar5 = ((uint)sVar6 & 0x3fffffff) + 0x49;
      }
      puVar7 = (undefined8 *)sqlite3DbMallocZero(param_1,iVar5);
      if (puVar7 != (undefined8 *)0x0) {
        uVar3 = param_2[1];
        *puVar7 = *param_2;
        puVar7[1] = uVar3;
        uVar3 = param_2[3];
        puVar7[2] = param_2[2];
        puVar7[3] = uVar3;
        uVar3 = param_2[5];
        puVar7[4] = param_2[4];
        puVar7[5] = uVar3;
        uVar3 = param_2[7];
        puVar7[6] = param_2[6];
        puVar7[7] = uVar3;
        uVar3 = param_2[8];
        puVar7[7] = puVar7 + 9;
        __s = (char *)param_2[7];
        puVar7[8] = uVar3;
        if (__s == (char *)0x0) {
          sVar6 = 1;
        }
        else {
          sVar6 = strlen(__s);
          sVar6 = (ulong)((uint)sVar6 & 0x3fffffff) + 1;
        }
        memcpy(puVar7 + 9,__s,sVar6);
        puVar7[3] = local_20;
        *(uint *)((long)puVar7 + 4) = *(uint *)((long)puVar7 + 4) | 0x10;
        puVar7[1] = local_18;
        goto LAB_0040d1a4;
      }
    }
  }
  puVar7 = param_2;
LAB_0040d1a4:
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return puVar7;
}

