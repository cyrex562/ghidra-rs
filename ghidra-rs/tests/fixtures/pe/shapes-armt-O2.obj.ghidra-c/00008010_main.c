
/* WARNING: Heritage AFTER dead removal. Example location: s1 : 0x00008162 */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Restarted to delay deadcode elimination for space: register */

uint main(int param_1,int param_2)

{
  undefined4 uVar1;
  int iVar2;
  int iVar3;
  undefined4 uVar4;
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
  int iVar25;
  uint uVar26;
  int iVar27;
  uint in_fpscr;
  float fVar28;
  double in_d0;
  undefined4 uVar29;
  undefined4 in_s3;
  double dVar30;
  undefined1 auStack_84 [32];
  undefined4 local_64;
  undefined8 local_60;
  undefined8 uStack_58;
  
  local_60 = _DAT_00000048;
  uStack_58 = _DAT_00000050;
  local_64 = 0x35;
  iVar2 = rect_area();
  rect_grow(&local_60,param_1);
  iVar3 = rect_area(&local_60);
  catalog_total();
  if (param_1 < 2) {
    uVar4 = 0x6c;
  }
  else {
    uVar4 = *(undefined4 *)(param_2 + 4);
  }
  iVar5 = catalog_find(uVar4);
  iVar6 = count_chars(0x70,0x73);
  copy_upper(auStack_84,0x7c);
  iVar7 = str_hash(auStack_84);
  iVar8 = flags_bump(&local_64);
  iVar9 = sum_all(4,1,2,3,param_1);
  iVar10 = find_pair(0x58,5,0x19);
  iVar11 = goto_retry(param_1 * 0x14);
  iVar12 = dispatch(param_1 % 3,6,7);
  uVar4 = 0;
  if (-3 < param_1) {
    iVar27 = 0;
    do {
      uVar4 = list_push(uVar4,iVar27 * iVar27);
      iVar27 = iVar27 + 1;
    } while ((param_1 + 2U & ~((int)(param_1 + 2U) >> 0x1f)) + 1 != iVar27);
  }
  iVar27 = nested_switch(param_1,1);
  iVar13 = flags_pack(1,5,param_1);
  dVar30 = (double)VectorSignedToFloat(param_1,(byte)(in_fpscr >> 0x16) & 3);
  uVar29 = (undefined4)((ulonglong)(dVar30 * 400.5) >> 0x20);
  iVar14 = float_to_int_clamped(SUB84(dVar30 * 400.5,0));
  fVar28 = SUB84(dVar30,0);
  poly(fVar28);
  scale_f(0x3fc00000,param_1);
  lerp(0,uVar29,0,in_s3,0);
  union_float_bits(0x3f800000);
  iVar15 = union_swap(0x11223344);
  iVar16 = point_dist2(param_1,2,5,param_1 + 1);
  iVar17 = list_sum(uVar4);
  list_free(uVar4);
  iVar18 = fib(param_1 + 8);
  uVar1 = DAT_0000210c;
  uVar4 = g_big;
  iVar19 = mul64(g_big,DAT_0000210c,param_1,param_1 >> 0x1f);
  iVar20 = div64(uVar4,uVar1,param_1,param_1 >> 0x1f);
  iVar21 = mod64(uVar4,uVar1,1000,0);
  iVar22 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar23 = next_id();
  iVar24 = next_id();
  iVar25 = table_lookup(param_1);
  uVar26 = iVar25 + iVar17 + iVar2 + iVar3 + (int)(longlong)in_d0 + iVar5 + iVar6 + iVar7 + iVar8 +
                             iVar9 + iVar10 + iVar11 + iVar12 + iVar27 + iVar13 + iVar14 +
                             (int)fVar28 + iVar15 + iVar16 +
                             (int)(longlong)
                                  ((double)CONCAT44(uVar29,fVar28) +
                                  (double)CONCAT44(uVar29,fVar28) + (double)fVar28) + iVar18 +
                    iVar22 + iVar23 + iVar20 + iVar19 + iVar21 + iVar24 + g_counter;
  log_value(0x83,uVar26);
  return uVar26 & 0xff;
}

