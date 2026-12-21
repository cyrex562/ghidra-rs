
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint entry(int param_1,long param_2)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  uint uVar25;
  float fVar26;
  float fVar27;
  double dVar28;
  double dVar29;
  double dVar30;
  char *local_b8;
  int local_a4;
  undefined8 local_a0;
  undefined4 local_6c;
  undefined8 local_68;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined4 local_48;
  undefined1 local_38 [40];
  long local_10;
  
  local_10 = *(long *)PTR____stack_chk_guard_100003008;
  local_68 = 0;
  local_60 = 0x300000004;
  local_6c = 0x35;
  local_58 = 0x400000001;
  local_50 = 0x1000000009;
  local_48 = 0x19;
  iVar1 = _point_dist2(CONCAT44(2,param_1),CONCAT44(param_1 + 1,5));
  iVar2 = _rect_area(&local_68);
  _rect_grow(&local_68,param_1);
  iVar3 = _rect_area(&local_68);
  iVar4 = _union_swap(0x11223344);
  fVar26 = (float)_union_float_bits(0x3f800000);
  dVar28 = (double)_catalog_total();
  if (param_1 < 2) {
    local_b8 = "nut";
  }
  else {
    local_b8 = *(char **)(param_2 + 8);
  }
  iVar5 = _catalog_find(local_b8);
  iVar6 = _count_chars("mississippi",0x73);
  _copy_upper(local_38,"shapes");
  iVar7 = _str_hash(local_38);
  dVar29 = (double)_lerp(0x3ff0000000000000,0x4014000000000000,0x3fd0000000000000);
  fVar27 = (float)_scale_f(0x3fc00000,param_1);
  dVar30 = (double)_poly((double)param_1);
  iVar8 = _float_to_int_clamped((double)param_1 * 400.5);
  iVar9 = _flags_pack(1,5,param_1);
  iVar10 = _flags_bump(&local_6c);
  iVar11 = _sum_all(4,1,2,3,param_1);
  iVar12 = _find_pair(&local_58,5,0x19);
  iVar13 = _nested_switch(param_1,1);
  iVar14 = _goto_retry(param_1 * 0x14);
  iVar15 = _dispatch((long)param_1 % 3 & 0xffffffff,6,7);
  local_a0 = 0;
  for (local_a4 = 0; local_a4 < param_1 + 3; local_a4 = local_a4 + 1) {
    local_a0 = _list_push(local_a0,local_a4 * local_a4);
  }
  iVar16 = _list_sum(local_a0);
  _list_free(local_a0);
  iVar17 = _fib(param_1 + 8);
  iVar18 = _mul64(_g_big,(long)param_1);
  iVar19 = _div64(_g_big,(long)param_1);
  iVar20 = _mod64(_g_big,1000);
  iVar21 = _shifts(param_1 * -0x40,0x80000000,param_1);
  iVar22 = _next_id();
  iVar23 = _next_id();
  iVar24 = _table_lookup(param_1);
  uVar25 = iVar22 + iVar23 + iVar24 + __g_counter +
           iVar21 + iVar18 + iVar19 + iVar20 +
                    iVar17 + iVar16 + iVar15 + iVar12 + iVar13 + iVar14 +
                                               iVar11 + iVar9 + iVar10 +
                                                        iVar8 + (int)(dVar29 + (double)fVar27 +
                                                                     dVar30) +
                                                                iVar7 + iVar6 + (int)dVar28 + iVar5
                                                                                + iVar4 + (int)
                                                  fVar26 + iVar3 + iVar1 + iVar2;
  _log_value("total",uVar25);
  if (*(long *)PTR____stack_chk_guard_100003008 != local_10) {
                    /* WARNING: Subroutine does not return */
    ___stack_chk_fail();
  }
  return uVar25 & 0xff;
}

