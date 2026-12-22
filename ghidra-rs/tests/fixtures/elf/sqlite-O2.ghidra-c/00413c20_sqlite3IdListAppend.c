
long * sqlite3IdListAppend(undefined8 *param_1,long *param_2,long *param_3)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  undefined8 uVar5;
  long *plVar6;
  long in_FS_OFFSET;
  int local_44;
  long local_40;
  
  uVar5 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((param_2 == (long *)0x0) &&
     (param_2 = (long *)sqlite3DbMallocZero(uVar5,0x10), param_2 == (long *)0x0)) {
    param_2 = (long *)0x0;
  }
  else {
    lVar4 = sqlite3ArrayAllocate(uVar5,*param_2,0x10,param_2 + 1,&local_44);
    *param_2 = lVar4;
    if (local_44 < 0) {
      sqlite3IdListDelete_part_0(uVar5,param_2);
      param_2 = (long *)0x0;
    }
    else {
      uVar5 = sqlite3DbStrNDup(uVar5,*param_3,(int)param_3[1]);
      sqlite3Dequote();
      *(undefined8 *)(lVar4 + (long)local_44 * 0x10) = uVar5;
      if ((((1 < *(byte *)((long)param_1 + 0x10c)) &&
           (lVar4 = *(long *)(*param_2 + (long)local_44 * 0x10), lVar4 != 0)) &&
          (*(byte *)((long)param_1 + 0x10c) != 3)) &&
         (plVar6 = (long *)sqlite3DbMallocZero(*param_1,0x20), plVar6 != (long *)0x0)) {
        lVar2 = *param_3;
        lVar3 = param_3[1];
        lVar1 = param_1[0x31];
        *plVar6 = lVar4;
        plVar6[3] = lVar1;
        plVar6[1] = lVar2;
        plVar6[2] = lVar3;
        param_1[0x31] = plVar6;
      }
    }
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return param_2;
}

