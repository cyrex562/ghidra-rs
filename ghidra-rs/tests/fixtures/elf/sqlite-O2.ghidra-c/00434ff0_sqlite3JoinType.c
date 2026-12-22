
byte sqlite3JoinType(undefined8 param_1,long param_2,undefined8 param_3,long param_4)

{
  long *plVar1;
  byte bVar2;
  int iVar3;
  long *plVar4;
  byte *pbVar5;
  ulong uVar6;
  char *pcVar7;
  int iVar8;
  long in_FS_OFFSET;
  long local_58;
  undefined8 local_50;
  long local_48;
  long local_40 [2];
  
  local_40[0] = *(long *)(in_FS_OFFSET + 0x28);
  bVar2 = 0;
  local_58 = param_2;
  local_50 = param_3;
  plVar4 = &local_58;
  local_48 = param_4;
  do {
    plVar1 = (long *)*plVar4;
    if (plVar1 == (long *)0x0) break;
    uVar6 = (ulong)*(uint *)(plVar1 + 1);
    iVar8 = 0;
    pcVar7 = "naturaleftouterightfullinnercross";
    pbVar5 = &aKeyword_46;
    while ((((uint)uVar6 != (uint)pbVar5[1] || (*plVar1 == 0)) ||
           (iVar3 = sqlite3_strnicmp_part_0(*plVar1,pcVar7 + *pbVar5,uVar6 & 0xffffffff), iVar3 != 0
           ))) {
      iVar8 = iVar8 + 1;
      pbVar5 = pbVar5 + 3;
      if (iVar8 == 7) goto LAB_00435135;
    }
    plVar4 = plVar4 + 1;
    bVar2 = bVar2 | (&DAT_004bb9b2)[(long)iVar8 * 3];
  } while (plVar4 != local_40);
  if (((~bVar2 & 0x21) == 0) || ((bVar2 & 0x40) != 0)) {
LAB_00435135:
    sqlite3ErrorMsg(param_1,"unknown or unsupported join type: %T %T%s%T",param_2,param_3,
                    &DAT_004b83bf + (param_4 == 0),param_4);
  }
  else {
    if (((bVar2 & 0x20) == 0) || ((bVar2 & 0x18) == 8)) goto LAB_00435163;
    sqlite3ErrorMsg(param_1,"RIGHT and FULL OUTER JOINs are not currently supported");
  }
  bVar2 = 1;
LAB_00435163:
  if (local_40[0] != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return bVar2;
}

