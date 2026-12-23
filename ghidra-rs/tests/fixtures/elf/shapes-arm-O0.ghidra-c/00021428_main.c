
/* WARNING: Heritage AFTER dead removal. Example location: s1 : 0x000215ec */
/* WARNING: Restarted to delay deadcode elimination for space: register */

uint main(int param_1,int param_2)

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
  uint in_fpscr;
  double in_d0;
  double dVar26;
  undefined4 in_s3;
  double dVar27;
  undefined *local_8c;
  int local_7c;
  undefined4 local_78;
  undefined4 local_54;
  undefined8 local_50;
  undefined8 uStack_48;
  undefined8 local_40 [2];
  undefined4 local_30;
  undefined1 auStack_2c [32];
  usize local_c;
  
  local_c = __stack_chk_guard;
  local_50 = 0;
  uStack_48 = 0x300000004;
  local_54 = 0x35;
  local_40[0] = 0x400000001;
  local_40[1] = 0x1000000009;
  local_30 = 0x19;
  iVar1 = point_dist2(param_1,2,5,param_1 + 1);
  iVar2 = rect_area(&local_50);
  rect_grow(&local_50,param_1);
  iVar3 = rect_area(&local_50);
  iVar4 = union_swap(0x11223344);
  union_float_bits(0x3f800000);
  catalog_total();
  if (param_1 < 2) {
    local_8c = &DAT_000104f3;
  }
  else {
    local_8c = *(undefined **)(param_2 + 4);
  }
  iVar5 = catalog_find(local_8c);
  iVar6 = count_chars("mississippi",0x73);
  copy_upper(auStack_2c,"shapes");
  iVar7 = str_hash(auStack_2c);
  lerp(0,(int)((ulonglong)in_d0 >> 0x20),0,in_s3,0);
  scale_f(0x3fc00000,param_1);
  dVar26 = (double)VectorSignedToFloat(param_1,(byte)(in_fpscr >> 0x16) & 3);
  poly(SUB84(dVar26,0));
  dVar27 = (double)VectorSignedToFloat(param_1,(byte)(in_fpscr >> 0x16) & 3);
  iVar8 = float_to_int_clamped(SUB84(dVar27 * 400.5,0));
  iVar9 = flags_pack(1,5,param_1);
  iVar10 = flags_bump(&local_54);
  iVar11 = sum_all(4,1,2,3);
  iVar12 = find_pair(local_40,5,0x19);
  iVar13 = nested_switch(param_1,1);
  iVar14 = goto_retry(param_1 * 0x14);
  iVar15 = dispatch(param_1 % 3,6,7);
  local_78 = 0;
  local_7c = 0;
  while( true ) {
    if (param_1 + 3 <= local_7c) break;
    local_78 = list_push(local_78,local_7c * local_7c);
    local_7c = local_7c + 1;
  }
  iVar16 = list_sum(local_78);
  list_free(local_78);
  iVar17 = fib(param_1 + 8);
  iVar18 = mul64((undefined4)g_big,g_big._4_4_,param_1,param_1 >> 0x1f);
  iVar19 = div64((undefined4)g_big,g_big._4_4_,param_1,param_1 >> 0x1f);
  iVar20 = mod64((undefined4)g_big,g_big._4_4_,1000,0);
  iVar21 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar22 = next_id();
  iVar23 = next_id();
  iVar24 = table_lookup(param_1);
  uVar25 = iVar1 + iVar2 + iVar3 + iVar4 + (int)SUB84(in_d0,0) + (int)(longlong)in_d0 + iVar5 +
           iVar6 + iVar7 + (int)(longlong)(in_d0 + (double)SUB84(in_d0,0) + dVar26) + iVar8 +
           iVar9 + iVar10 + iVar11 + iVar12 + iVar13 + iVar14 + iVar15 + iVar16 + iVar17 +
           iVar18 + iVar19 + iVar20 + iVar21 + iVar22 + iVar23 + iVar24 + g_counter;
  log_value("total",uVar25);
  if (__stack_chk_guard != local_c) {
                    /* WARNING: Subroutine does not return */
    __chk_fail();
  }
  return uVar25 & 0xff;
}

