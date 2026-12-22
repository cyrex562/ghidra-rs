
long localtimeOffset(long *param_1,undefined8 *param_2,undefined4 *param_3)

{
  long lVar1;
  tm *ptVar2;
  undefined2 uVar3;
  long in_FS_OFFSET;
  long local_a0;
  long local_98;
  int iStack_90;
  undefined4 uStack_8c;
  undefined4 local_88;
  undefined4 uStack_84;
  undefined4 uStack_80;
  undefined4 uStack_7c;
  double local_78;
  undefined8 uStack_70;
  long local_68;
  undefined8 local_60;
  undefined8 uStack_58;
  int local_50;
  double local_48;
  undefined4 local_3f;
  long local_30;
  
  local_98 = *param_1;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  iStack_90 = (int)param_1[1];
  uStack_8c = (undefined4)((ulong)param_1[1] >> 0x20);
  local_88 = (undefined4)param_1[2];
  uStack_84 = (undefined4)((ulong)param_1[2] >> 0x20);
  uStack_80 = (undefined4)param_1[3];
  uStack_7c = (undefined4)((ulong)param_1[3] >> 0x20);
  local_78 = (double)param_1[4];
  lVar1 = param_1[5];
  if (*(char *)((long)param_1 + 0x2a) == '\0') {
    uStack_70._3_5_ = (undefined5)((ulong)lVar1 >> 0x18);
    uStack_70._0_2_ = (ushort)lVar1;
    uStack_70._0_3_ = (uint3)(ushort)uStack_70;
    computeYMD_part_0(&local_98);
    uVar3 = uStack_70._2_2_;
  }
  else {
    local_98 = *param_1;
    iStack_90 = (int)param_1[1];
    local_78 = (double)param_1[4];
    uVar3 = *(undefined2 *)((long)param_1 + 0x2a);
    uStack_70 = lVar1;
  }
  lVar1 = uStack_70;
  if ((char)((ushort)uVar3 >> 8) == '\0') {
    uStack_70._0_3_ = CONCAT12((char)uVar3,(ushort)uStack_70);
    uStack_70._4_4_ = SUB84(lVar1,4);
    uStack_70._0_4_ = (uint)(uint3)uStack_70;
    computeHMS_part_0();
    uVar3 = uStack_70._2_2_;
  }
  if (iStack_90 - 0x7b3U < 0x43) {
    local_78 = (double)(int)(local_78 + 0.5);
  }
  else {
    iStack_90 = 2000;
    uStack_8c = 1;
    local_88 = 1;
    uStack_84 = 0;
    uStack_80 = 0;
    local_78 = 0.0;
  }
  uStack_70._0_4_ = CONCAT22(uVar3,(ushort)uStack_70);
  uStack_7c = 0;
  computeJD_part_0();
  lVar1 = local_98;
  local_a0 = local_98 / 1000 + -0x3118a36940;
  ptVar2 = localtime(&local_a0);
  if ((DAT_004d92f8 == 0) && (ptVar2 != (tm *)0x0)) {
    local_3f = 0x10100;
    local_50 = ptVar2->tm_min;
    uStack_58 = CONCAT44(ptVar2->tm_hour,ptVar2->tm_mday);
    local_60 = CONCAT44(ptVar2->tm_mon + 1,ptVar2->tm_year + 0x76c);
    local_48 = (double)ptVar2->tm_sec;
    computeJD_part_0(&local_68);
    *param_3 = 0;
    local_68 = local_68 - lVar1;
  }
  else {
    *(undefined4 *)((long)param_2 + 0x24) = 1;
    sqlite3VdbeMemSetStr(*param_2,"local time unavailable",0xffffffffffffffff,1,0xffffffffffffffff);
    *param_3 = 1;
    local_68 = 0;
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_68;
}

