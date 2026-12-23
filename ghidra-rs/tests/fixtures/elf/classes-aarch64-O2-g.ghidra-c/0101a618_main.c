
int main(int argc,char **argv)

{
  undefined8 *puVar1;
  int *piVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  undefined4 uVar7;
  size_t size;
  undefined8 *puVar8;
  int *piVar9;
  undefined8 *puVar10;
  int *piVar11;
  value_type *__s;
  bool bVar12;
  int iVar13;
  int iVar14;
  undefined8 *puVar15;
  long *static_ptr;
  long *static_ptr_00;
  void *pvVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  ulong uVar20;
  long lVar21;
  ulong uVar22;
  uint uVar23;
  ulong uVar24;
  int *piVar25;
  uint uVar26;
  ulong uVar27;
  uint uVar28;
  int iVar29;
  int iVar30;
  int iVar31;
  int iVar32;
  int iVar33;
  int iVar34;
  int iVar35;
  int iVar36;
  int iVar37;
  int iVar38;
  int iVar39;
  int iVar40;
  undefined8 uVar41;
  int local_d4;
  int local_d0;
  __rep local_b8;
  int local_9c;
  int *local_98;
  int *local_90;
  int *local_88;
  __rep local_80;
  int *local_68;
  
  INSERT(0,'\x02',1,7);
                    /* Unresolved local var: string d@[DW_OP_breg31(sp): +72]
                       Unresolved local var: int y@[???]
                       Unresolved local var: Pair p@[???]
                       Unresolved local var: int total@[???]
                       Unresolved local var: int x@[???] */
                    /* Unresolved local var: string s@[???] */
  INSERT(local_b8.__s.field_0,'\0',0,1);
  local_b8.__s.__data_[0] = 'n';
  local_b8.__s.__data_[1] = '=';
                    /* Unresolved local var: size_t __count@[???] */
  local_b8.__s.__data_[2] = '\0';
  geo::Shape::live_count = geo::Shape::live_count + 2;
                    /* try { // try from 0101a664 to 0101a66f has its CatchHandler @ 0101aed8 */
  std::__1::to_string((string *)&local_80.__s,argc);
  if (ZPULL(local_80.__l.field_0,0,1) == 0) {
    uVar41 = ZPULL(local_80.__l.field_0,1,0x3f) & 0x7f;
    __s = local_80.__s.__data_;
  }
  else {
    uVar41 = local_80._8_8_;
    __s = (value_type *)local_80._16_8_;
  }
                    /* try { // try from 0101a688 to 0101a68f has its CatchHandler @ 0101aeb8 */
  std::__1::basic_string<char,_std::__1::char_traits<char>,_std::__1::allocator<char>_>::append
            ((basic_string<char,_std::__1::char_traits<char>,_std::__1::allocator<char>_> *)
             &local_b8.__s,__s,uVar41);
  if (ZPULL(local_80.__l.field_0,0,1) != 0) {
    free(local_80.__l.__data_);
  }
                    /* Unresolved local var: Shape *[3] shapes@[???]
                       Unresolved local var: int total@[???]
                       try { // try from 0101a6a8 to 0101a723 has its CatchHandler @ 0101aedc */
  puVar15 = operator_new(0x18);
  iVar5 = geo::Shape::live_count;
  uVar3 = argc + 2;
  *(undefined4 *)(puVar15 + 1) = 10;
  *(uint *)((long)puVar15 + 0xc) = uVar3;
  geo::Shape::live_count = geo::Shape::live_count + 1;
  *puVar15 = &PTR__Shape_01048d90;
  *(undefined4 *)(puVar15 + 2) = 3;
  static_ptr = operator_new(0x18);
  iVar17 = argc + 1;
  iVar4 = iVar5 + 2;
  *(undefined4 *)(static_ptr + 1) = 0xb;
  *(int *)((long)static_ptr + 0xc) = iVar17;
  geo::Shape::live_count = iVar4;
  *static_ptr = (long)&PTR__Shape_01048e78;
  *(int *)(static_ptr + 2) = iVar17;
  *(int *)((long)static_ptr + 0x14) = iVar17;
  static_ptr_00 = operator_new(0x10);
  iVar5 = iVar5 + 3;
  geo::Shape::live_count = iVar5;
                    /* Unresolved local var: int i@[???]
                       Unresolved local var: Square * sq@[???] */
  *(undefined4 *)(static_ptr_00 + 1) = 0xc;
  *(int *)((long)static_ptr_00 + 0xc) = argc;
  *static_ptr_00 = (long)&PTR__Shape_01048e28;
  pvVar16 = __dynamic_cast(puVar15,(__class_type_info *)&geo::Shape::typeinfo,
                           (__class_type_info *)&geo::Square::typeinfo,0);
  if (pvVar16 == (void *)0x0) {
    pvVar16 = __dynamic_cast(puVar15,(__class_type_info *)&geo::Shape::typeinfo,
                             (__class_type_info *)&geo::Rect::typeinfo,0);
    if (pvVar16 == (void *)0x0) {
      pvVar16 = __dynamic_cast(puVar15,(__class_type_info *)&geo::Shape::typeinfo,
                               (__class_type_info *)&geo::Circle::typeinfo,0);
      iVar17 = 0;
      if (pvVar16 != (void *)0x0) {
        iVar17 = 300;
      }
    }
    else {
      iVar17 = 200;
    }
  }
  else {
    iVar17 = *(int *)((long)pvVar16 + 0x14) + 100;
  }
  pvVar16 = __dynamic_cast(static_ptr,(__class_type_info *)&geo::Shape::typeinfo,
                           (__class_type_info *)&geo::Square::typeinfo,0);
  if (pvVar16 == (void *)0x0) {
    pvVar16 = __dynamic_cast(static_ptr,(__class_type_info *)&geo::Shape::typeinfo,
                             (__class_type_info *)&geo::Rect::typeinfo,0);
    if (pvVar16 == (void *)0x0) {
      pvVar16 = __dynamic_cast(static_ptr,(__class_type_info *)&geo::Shape::typeinfo,
                               (__class_type_info *)&geo::Circle::typeinfo,0);
      iVar18 = 0;
      if (pvVar16 != (void *)0x0) {
        iVar18 = 300;
      }
    }
    else {
      iVar18 = 200;
    }
  }
  else {
    iVar18 = *(int *)((long)pvVar16 + 0x14) + 100;
  }
  pvVar16 = __dynamic_cast(static_ptr_00,(__class_type_info *)&geo::Shape::typeinfo,
                           (__class_type_info *)&geo::Square::typeinfo,0);
  if (pvVar16 == (void *)0x0) {
    pvVar16 = __dynamic_cast(static_ptr_00,(__class_type_info *)&geo::Shape::typeinfo,
                             (__class_type_info *)&geo::Rect::typeinfo,0);
    if (pvVar16 == (void *)0x0) {
      pvVar16 = __dynamic_cast(static_ptr_00,(__class_type_info *)&geo::Shape::typeinfo,
                               (__class_type_info *)&geo::Circle::typeinfo,0);
      iVar19 = 0;
      if (pvVar16 != (void *)0x0) {
        iVar19 = 300;
      }
    }
    else {
      iVar19 = 200;
    }
  }
  else {
    iVar19 = *(int *)((long)pvVar16 + 0x14) + 100;
  }
                    /* Unresolved local var: int i@[???] */
  geo::Shape::live_count = iVar4;
  free(puVar15);
  (**(code **)(*static_ptr + 8))(static_ptr);
  (**(code **)(*static_ptr_00 + 8))(static_ptr_00);
  iVar4 = geo::Shape::live_count;
                    /* Unresolved local var: Stack<int> si@[???]
                       Unresolved local var: Stack<long_long> sl@[???]
                       Unresolved local var: int popped@[???]
                       try { // try from 0101a900 to 0101a907 has its CatchHandler @ 0101aedc */
  pvVar16 = operator_new(0x20);
                    /* Unresolved local var: int i@[???] */
  uVar6 = argc + 3;
  uVar27 = (ulong)uVar6;
  if (-5 < argc) {
    iVar29 = 0;
    uVar23 = argc + 4U & ((int)(argc + 4U) >> 0x1f ^ 0xffffffffU);
    uVar26 = 0;
    do {
      if (uVar26 == 8) {
        if (uVar23 == 0) {
          uVar28 = 6;
          local_d0 = *(int *)((long)pvVar16 + 0x18) + *(int *)((long)pvVar16 + 0x1c);
          uVar20 = 6;
          goto LAB_0101a9ac;
        }
        uVar28 = 8;
      }
      else {
        uVar28 = uVar26 + 1;
        *(int *)((long)pvVar16 + (long)(int)uVar26 * 4) = iVar29;
        if (uVar23 == 0) goto LAB_0101a978;
      }
      uVar23 = uVar23 - 1;
      iVar29 = iVar29 + 3;
      uVar26 = uVar28;
    } while( true );
  }
  free(pvVar16);
  iVar29 = 0;
  uVar28 = 0;
  local_d4 = 5;
  local_d0 = 0;
                    /* Unresolved local var: int bias@[???]
                       Unresolved local var: int viaLambda@[???]
                       Unresolved local var: int acc@[???]
                       Unresolved local var: int i@[???] */
LAB_0101aa9c:
  uVar20 = (long)argc * 100;
  iVar32 = 0;
  if (0xf9 < uVar20) {
    uVar20 = 0xfa;
  }
  iVar34 = 0x32;
  if (0 < argc) {
    iVar34 = (int)uVar20;
  }
                    /* Unresolved local var: int r@[???]
                       Unresolved local var: Failure * f@[???]
                       Unresolved local var: int i@[???] */
  iVar14 = argc;
  if (argc <= argc + 5) {
    iVar14 = argc + 5;
  }
  iVar30 = argc;
  do {
                    /* Unresolved local var: Failure * f@[???]
                       try { // try from 0101aaf4 to 0101aafb has its CatchHandler @ 0101ab10 */
    iVar13 = guarded(iVar30);
    iVar30 = iVar30 + 1;
    iVar32 = iVar13 + iVar32;
  } while (iVar14 + 1 != iVar30);
                    /* try { // try from 0101ab48 to 0101ab4b has its CatchHandler @ 0101ae90 */
  iVar14 = guarded(argc * 200 + 0x68);
                    /* Unresolved local var: int * buf@[???]
                       Unresolved local var: int total@[???] */
  size = uVar27 << 2;
  if ((int)uVar6 < 0) {
    size = 0xffffffffffffffff;
  }
                    /* try { // try from 0101ab5c to 0101ab5f has its CatchHandler @ 0101aedc */
  pvVar16 = operator_new(size);
                    /* Unresolved local var: int i@[???] */
  if ((int)uVar6 < 1) {
    iVar30 = 0;
  }
  else {
    if (uVar6 != 1) {
      uVar20 = 0;
      uVar22 = uVar27 & 0x7ffffffe;
      do {
        iVar30 = (int)uVar20;
        piVar25 = (int *)((long)pvVar16 + uVar20 * 4);
        uVar20 = uVar20 + 2;
        *piVar25 = iVar30 * iVar30;
        piVar25[1] = (iVar30 + 1) * (iVar30 + 1);
        if (uVar22 == uVar20) goto joined_r0x0101aba8;
      } while( true );
    }
    uVar22 = 0;
    do {
      *(int *)((long)pvVar16 + uVar22 * 4) = (int)uVar22 * (int)uVar22;
      uVar22 = uVar22 + 1;
joined_r0x0101aba8:
    } while (uVar22 != uVar27);
    if (uVar6 < 8) {
      uVar22 = 0;
      iVar30 = 0;
    }
    else {
      iVar30 = 0;
      iVar13 = 0;
      iVar31 = 0;
      iVar33 = 0;
      iVar35 = 0;
      iVar36 = 0;
      iVar37 = 0;
      iVar38 = 0;
      uVar22 = uVar27 & 0x7ffffff8;
      puVar15 = (undefined8 *)((long)pvVar16 + 0x10);
      uVar20 = uVar27 & 0x7ffffff8;
      do {
        puVar1 = puVar15 + -2;
        puVar8 = puVar15 + -1;
        puVar10 = puVar15 + 1;
        uVar41 = *puVar15;
        uVar20 = uVar20 - 8;
        puVar15 = puVar15 + 4;
        iVar30 = (int)*puVar1 + iVar30;
        iVar13 = (int)((ulong)*puVar1 >> 0x20) + iVar13;
        iVar31 = (int)*puVar8 + iVar31;
        iVar33 = (int)((ulong)*puVar8 >> 0x20) + iVar33;
        iVar35 = (int)uVar41 + iVar35;
        iVar36 = (int)((ulong)uVar41 >> 0x20) + iVar36;
        iVar37 = (int)*puVar10 + iVar37;
        iVar38 = (int)((ulong)*puVar10 >> 0x20) + iVar38;
      } while (uVar20 != 0);
      iVar30 = iVar35 + iVar30 + iVar36 + iVar13 + iVar37 + iVar31 + iVar38 + iVar33;
      if (uVar22 == uVar27) goto LAB_0101ac2c;
    }
    lVar21 = uVar27 - uVar22;
    piVar25 = (int *)((long)pvVar16 + uVar22 * 4);
    do {
      lVar21 = lVar21 + -1;
      iVar30 = *piVar25 + iVar30;
      piVar25 = piVar25 + 1;
    } while (lVar21 != 0);
  }
LAB_0101ac2c:
  free(pvVar16);
  iVar13 = 6;
  if (argc < 1) {
    iVar13 = 4;
  }
                    /* Unresolved local var: vector<int,_std::__1::allocator<int>_> v@[???]
                       Unresolved local var: int total@[???]
                       Unresolved local var: int i@[???] */
  local_98 = (int *)0x0;
  local_90 = (int *)0x0;
  local_88 = (int *)0x0;
  if (argc < -3) {
    iVar31 = 0;
    goto LAB_0101ad68;
  }
  iVar33 = 0;
  iVar31 = (uVar6 & ((int)uVar6 >> 0x1f ^ 0xffffffffU)) + 1;
  do {
                    /* Unresolved local var: pointer __end@[???] */
    local_9c = iVar33;
    local_80.__l.field_0 = (anon_struct_8_2_1db05d02_for___long_0)&local_68;
    local_80.__l.__size_ = (size_type)&local_9c;
    local_80.__l.__data_ = (pointer)&local_98;
    local_68 = local_90;
    if (local_90 < local_88) {
                    /* Unresolved local var: _ConstructTransaction __tx@[???] */
      *local_90 = iVar33;
      local_90 = local_90 + 1;
    }
    else {
                    /* try { // try from 0101aca4 to 0101acab has its CatchHandler @ 0101ae6c */
      std::__1::vector<int,_std::__1::allocator<int>_>::emplace_back<int>::anon_class_24_3_f9b851c5
      ::operator()((anon_class_24_3_f9b851c5 *)&local_80.__s);
      local_90 = local_68;
    }
    iVar31 = iVar31 + -1;
    iVar33 = iVar33 + 5;
  } while (iVar31 != 0);
                    /* Unresolved local var: size_t i@[???] */
  if ((long)local_90 - (long)local_98 == 0) {
    iVar31 = 0;
    if (local_90 == (int *)0x0) {
      local_90 = (int *)0x0;
      goto LAB_0101ad68;
    }
  }
  else {
    uVar27 = (long)local_90 - (long)local_98 >> 2;
    if (uVar27 < 8) {
      uVar22 = 0;
      iVar31 = 0;
    }
    else {
      iVar31 = 0;
      iVar33 = 0;
      iVar35 = 0;
      iVar36 = 0;
      iVar37 = 0;
      iVar38 = 0;
      iVar39 = 0;
      iVar40 = 0;
      uVar22 = uVar27 & 0xfffffffffffffff8;
      piVar25 = local_98 + 4;
      uVar20 = uVar27 & 0xfffffffffffffff8;
      do {
        piVar2 = piVar25 + -4;
        piVar9 = piVar25 + -2;
        piVar11 = piVar25 + 2;
        uVar41 = *(undefined8 *)piVar25;
        uVar20 = uVar20 - 8;
        piVar25 = piVar25 + 8;
        iVar31 = (int)*(undefined8 *)piVar2 + iVar31;
        iVar33 = (int)((ulong)*(undefined8 *)piVar2 >> 0x20) + iVar33;
        iVar35 = (int)*(undefined8 *)piVar9 + iVar35;
        iVar36 = (int)((ulong)*(undefined8 *)piVar9 >> 0x20) + iVar36;
        iVar37 = (int)uVar41 + iVar37;
        iVar38 = (int)((ulong)uVar41 >> 0x20) + iVar38;
        iVar39 = (int)*(undefined8 *)piVar11 + iVar39;
        iVar40 = (int)((ulong)*(undefined8 *)piVar11 >> 0x20) + iVar40;
      } while (uVar20 != 0);
      iVar31 = iVar37 + iVar31 + iVar38 + iVar33 + iVar39 + iVar35 + iVar40 + iVar36;
      if (uVar27 == uVar22) goto LAB_0101ad58;
    }
    lVar21 = uVar27 - uVar22;
    piVar25 = local_98 + uVar22;
    do {
      lVar21 = lVar21 + -1;
      iVar31 = *piVar25 + iVar31;
      piVar25 = piVar25 + 1;
    } while (lVar21 != 0);
  }
LAB_0101ad58:
  local_90 = local_98;
                    /* Unresolved local var: size_t __size@[DW_OP_reg1(x1)] */
  free(local_98);
LAB_0101ad68:
  bVar12 = ZPULL(local_b8.__s.field_0,0,1) != 0;
  uVar7 = ZPULL(local_b8.__s.field_0,1,7);
  if (bVar12) {
    uVar7 = local_b8._8_4_;
  }
  uVar3 = local_d0 + uVar28 + iVar29 +
          local_d4 + (uVar3 + argc * argc) * 3 + (argc * 2 + 5 + (argc + 1) * 3) * (argc + 1) +
          (uVar3 + argc) * uVar6 + iVar31 + iVar30 + iVar14 + iVar32 + iVar4 + iVar19 + uVar7 +
          iVar18 + iVar17 + iVar5 + iVar34 + iVar13 + argc * 0x29 + 0x444;
  uVar41 = (ulong)&local_b8 | 1;
  if (bVar12) {
    uVar41 = local_b8._16_8_;
  }
  printf("%s total=%d live=%d\n",(char *)uVar41,uVar3,geo::Shape::live_count);
  if (ZPULL(local_b8.__s.field_0,0,1) != 0) {
    free(local_b8.__l.__data_);
  }
  geo::Shape::live_count = geo::Shape::live_count + -2;
  return uVar3 & 0x7f;
LAB_0101a978:
  if ((int)uVar26 < 0) {
    local_d0 = 0;
LAB_0101aa30:
    iVar29 = 0;
  }
  else {
    local_d0 = *(int *)((long)pvVar16 + (ulong)uVar26 * 4);
    if (uVar26 == 0) {
LAB_0101aa20:
      uVar28 = 0;
      goto LAB_0101aa30;
    }
    uVar28 = uVar26 - 1;
    uVar20 = (ulong)uVar28;
    local_d0 = *(int *)((long)pvVar16 + uVar20 * 4) + local_d0;
                    /* Unresolved local var: int s@[???]
                       Unresolved local var: int i@[???] */
    if (uVar28 == 0) goto LAB_0101aa20;
LAB_0101a9ac:
    if (uVar20 < 8) {
      uVar24 = 0;
      iVar29 = 0;
LAB_0101aa04:
      lVar21 = uVar20 - uVar24;
      piVar25 = (int *)((long)pvVar16 + uVar24 * 4);
      do {
        lVar21 = lVar21 + -1;
        iVar29 = *piVar25 + iVar29;
        piVar25 = piVar25 + 1;
      } while (lVar21 != 0);
    }
    else {
      iVar29 = 0;
      iVar32 = 0;
      iVar34 = 0;
      iVar14 = 0;
      iVar30 = 0;
      iVar13 = 0;
      iVar31 = 0;
      iVar33 = 0;
      uVar24 = uVar20 & 0x7ffffff8;
      puVar15 = (undefined8 *)((long)pvVar16 + 0x10);
      uVar22 = uVar20 & 0x7ffffff8;
      do {
        puVar1 = puVar15 + -2;
        puVar8 = puVar15 + -1;
        puVar10 = puVar15 + 1;
        uVar41 = *puVar15;
        uVar22 = uVar22 - 8;
        puVar15 = puVar15 + 4;
        iVar29 = (int)*puVar1 + iVar29;
        iVar32 = (int)((ulong)*puVar1 >> 0x20) + iVar32;
        iVar34 = (int)*puVar8 + iVar34;
        iVar14 = (int)((ulong)*puVar8 >> 0x20) + iVar14;
        iVar30 = (int)uVar41 + iVar30;
        iVar13 = (int)((ulong)uVar41 >> 0x20) + iVar13;
        iVar31 = (int)*puVar10 + iVar31;
        iVar33 = (int)((ulong)*puVar10 >> 0x20) + iVar33;
      } while (uVar22 != 0);
      iVar29 = iVar30 + iVar29 + iVar13 + iVar32 + iVar31 + iVar34 + iVar33 + iVar14;
      if (uVar20 != uVar24) goto LAB_0101aa04;
    }
  }
  free(pvVar16);
  if (argc < -2) {
    local_d4 = 5;
  }
  else {
    uVar20 = (ulong)uVar3 * (ulong)(argc + 1);
    local_d4 = argc * 2 + (argc << 1 | 1U) * uVar3 + (int)(uVar20 >> 1) * 3 +
               ((uint)((int)uVar20 * argc) >> 1) * 0x55555556;
    if (local_d4 < 6) {
      local_d4 = 5;
    }
    if (0x3b < local_d4) {
      local_d4 = 0x3c;
    }
  }
  goto LAB_0101aa9c;
}

