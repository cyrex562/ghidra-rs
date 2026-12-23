
/* WARNING: Heritage AFTER dead removal. Example location: s1 : 0x000106ee */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Restarted to delay deadcode elimination for space: register */

uint main(int param_1,int param_2)

{
  undefined4 uVar1;
  int iVar2;
  int iVar3;
  undefined4 *puVar4;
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
  undefined4 uVar27;
  int iVar28;
  uint in_fpscr;
  float fVar29;
  double in_d0;
  undefined4 uVar30;
  undefined4 in_s3;
  double dVar31;
  undefined1 auStack_84 [32];
  undefined4 local_64;
  undefined8 local_60;
  undefined8 uStack_58;
  
  local_60 = 0;
  uStack_58 = 0x300000004;
  local_64 = 0x35;
  iVar2 = rect_area();
  rect_grow(&local_60,param_1);
  iVar3 = rect_area(&local_60);
  catalog_total();
  if (param_1 < 2) {
    puVar4 = &_L_str_1;
  }
  else {
    puVar4 = *(undefined4 **)(param_2 + 4);
  }
  iVar5 = catalog_find(puVar4);
  iVar6 = count_chars("mississippi",0x73);
  copy_upper(auStack_84,"shapes");
  iVar7 = str_hash(auStack_84);
  iVar8 = flags_bump(&local_64);
  iVar9 = sum_all(4,1,2,3,param_1);
  iVar10 = find_pair(_L__const_main_pairs,5,0x19);
  iVar11 = goto_retry(param_1 * 0x14);
  iVar12 = dispatch(param_1 % 3,6,7);
  uVar27 = 0;
  if (-3 < param_1) {
    iVar28 = 0;
    do {
      uVar27 = list_push(uVar27,iVar28 * iVar28);
      iVar28 = iVar28 + 1;
    } while ((param_1 + 2U & ~((int)(param_1 + 2U) >> 0x1f)) + 1 != iVar28);
  }
  iVar28 = nested_switch(param_1,1);
  iVar13 = flags_pack(1,5,param_1);
  dVar31 = (double)VectorSignedToFloat(param_1,(byte)(in_fpscr >> 0x16) & 3);
  uVar30 = (undefined4)((ulonglong)(dVar31 * 400.5) >> 0x20);
  iVar14 = float_to_int_clamped(SUB84(dVar31 * 400.5,0));
  fVar29 = SUB84(dVar31,0);
  poly(fVar29);
  scale_f(0x3fc00000,param_1);
  lerp(0,uVar30,0,in_s3,0);
  union_float_bits(0x3f800000);
  iVar15 = union_swap(0x11223344);
  iVar16 = point_dist2(param_1,2,5,param_1 + 1);
  iVar17 = list_sum(uVar27);
  list_free(uVar27);
  iVar18 = fib(param_1 + 8);
  uVar1 = _DAT_000000de;
  uVar27 = _DAT_000000da;
  iVar19 = mul64(_DAT_000000da,_DAT_000000de,param_1,param_1 >> 0x1f);
  iVar20 = div64(uVar27,uVar1,param_1,param_1 >> 0x1f);
  iVar21 = mod64(uVar27,uVar1,1000,0);
  iVar22 = shifts(param_1 * -0x40,0x80000000,param_1);
  iVar23 = next_id();
  iVar24 = next_id();
  iVar25 = table_lookup(param_1);
  uVar26 = iVar25 + iVar2 + iVar3 + (int)(longlong)in_d0 + iVar5 + iVar6 + iVar7 + iVar8 + iVar9 +
                    iVar10 + iVar11 + iVar12 + iVar28 + iVar13 + iVar14 + (int)fVar29 + iVar15 +
                    iVar16 + (int)(longlong)
                                  ((double)CONCAT44(uVar30,fVar29) +
                                  (double)CONCAT44(uVar30,fVar29) + (double)fVar29) + iVar17 +
                    iVar18 + iVar22 + iVar23 + iVar19 + iVar20 + iVar21 + iVar24 + _DAT_0000005c;
  log_value("total",uVar26);
  return uVar26 & 0xff;
}

