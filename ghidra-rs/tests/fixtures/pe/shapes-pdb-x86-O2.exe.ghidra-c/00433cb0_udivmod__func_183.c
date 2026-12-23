
ulong128 * __cdecl
udivmod__func_183(ulong128 *__return_storage_ptr__,ulong128 param_1,ulong128 param_2,
                 ulong128 *param_3)

{
  longlong lVar1;
  ulong128 *puVar2;
  ulong64 uVar3;
  uint uVar4;
  uint uVar5;
  ulong128 *puVar6;
  ulong128 *puVar7;
  byte bVar8;
  byte bVar9;
  ulong128 *in_ECX;
  ulong128 *in_EDX;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  ulong128 *puVar16;
  uint uVar17;
  int iVar18;
  uint uVar19;
  ulong128 *puVar20;
  uint uVar21;
  uint uVar22;
  bool bVar23;
  bool bVar24;
  ulong64 uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  ulong128 *in_stack_00000008;
  uint local_34;
  ulong128 *local_30;
  ulong128 *local_2c;
  uint local_28;
  ulong128 *local_20;
  int local_1c;
  uint local_18;
  
  uVar3 = SUB168((undefined1  [16])param_1 >> 0x20,0);
  local_30 = param_1._4_4_;
  local_20 = __return_storage_ptr__;
  if ((ulong128 *)param_1 < (ulong128 *)param_2 ||
      (uint)((int)(ulong128 *)param_1 - (int)(ulong128 *)param_2) <
      (uint)(in_stack_00000008 < param_1._12_4_ ||
            (uint)((int)in_stack_00000008 - (int)param_1._12_4_) <
            (uint)(__return_storage_ptr__ < param_1._8_4_ ||
                  (uint)((int)__return_storage_ptr__ - (int)param_1._8_4_) <
                  (uint)(in_EDX < param_1._4_4_)))) {
    if (param_2._4_4_ != (uint *)0x0) {
      param_2._4_4_[2] = (uint)in_stack_00000008;
      param_2._4_4_[3] = (uint)(ulong128 *)param_1;
      *param_2._4_4_ = (uint)in_EDX;
      param_2._4_4_[1] = (uint)__return_storage_ptr__;
    }
    local_18 = 0;
LAB_00433d02:
    uVar17 = 0;
  }
  else {
    if (param_1._12_4_ == (ulong128 *)0x0 && (ulong128 *)param_2 == (ulong128 *)0x0) {
      local_2c = in_EDX;
      if ((ulong128 *)param_1 < param_1._8_4_ ||
          (uint)((int)(ulong128 *)param_1 - (int)param_1._8_4_) <
          (uint)(in_stack_00000008 < param_1._4_4_)) {
        uVar11 = 0x1f;
        if (param_1._4_4_ != (ulong128 *)0x0) {
          for (; (uint)param_1._4_4_ >> uVar11 == 0; uVar11 = uVar11 - 1) {
          }
        }
        uVar17 = 0x1f;
        if (param_1._8_4_ != (ulong128 *)0x0) {
          for (; (uint)param_1._8_4_ >> uVar17 == 0; uVar17 = uVar17 - 1) {
          }
        }
        uVar11 = uVar11 ^ 0x1f | 0x20;
        if (param_1._8_4_ != (ulong128 *)0x0) {
          uVar11 = uVar17 ^ 0x1f;
        }
        bVar8 = (byte)uVar11;
        puVar16 = in_stack_00000008;
        puVar20 = param_1._4_4_;
        if (uVar11 != 0) {
          puVar16 = (ulong128 *)((int)in_EDX << (bVar8 & 0x1f));
          local_2c = puVar16;
          if ((uVar11 & 0x20) != 0) {
            local_2c = (ulong128 *)0x0;
          }
          local_20 = (ulong128 *)
                     ((int)__return_storage_ptr__ << (bVar8 & 0x1f) |
                     (uint)in_EDX >> 0x20 - (bVar8 & 0x1f));
          if ((uVar11 & 0x20) != 0) {
            local_20 = puVar16;
          }
          uVar4 = (int)in_stack_00000008 << (bVar8 & 0x1f);
          uVar17 = uVar4;
          if ((uVar11 & 0x20) != 0) {
            uVar17 = 0;
          }
          uVar22 = (int)(ulong128 *)param_1 << (bVar8 & 0x1f) |
                   (uint)in_stack_00000008 >> 0x20 - (bVar8 & 0x1f);
          if ((uVar11 & 0x20) != 0) {
            uVar22 = uVar4;
          }
          puVar16 = (ulong128 *)((int)param_1._4_4_ << (bVar8 & 0x1f));
          puVar20 = puVar16;
          if ((uVar11 & 0x20) != 0) {
            puVar20 = (ulong128 *)0x0;
          }
          param_1._8_4_ =
               (ulong128 *)
               ((int)param_1._8_4_ << (bVar8 & 0x1f) | (uint)param_1._4_4_ >> 0x20 - (bVar8 & 0x1f))
          ;
          if ((uVar11 & 0x20) != 0) {
            param_1._8_4_ = puVar16;
          }
          bVar9 = -bVar8;
          uVar5 = (uint)__return_storage_ptr__ >> (bVar9 & 0x1f);
          uVar4 = uVar5;
          uVar11 = (uint)in_EDX >> (bVar9 & 0x1f) |
                   (int)__return_storage_ptr__ << 0x20 - (bVar9 & 0x1f);
          if ((bVar9 & 0x20) != 0) {
            uVar4 = 0;
            uVar11 = uVar5;
          }
          puVar16 = (ulong128 *)(uVar11 | uVar17);
          param_1._0_4_ = (ulong128 *)(uVar22 | uVar4);
        }
        uVar26 = __udivdi3(CONCAT44((ulong128 *)param_1,puVar16),ZEXT48(param_1._8_4_));
        lVar1 = (uVar26 & 0xffffffff) * ZEXT48(param_1._8_4_);
        puVar6 = (ulong128 *)lVar1;
        uVar11 = (int)puVar16 - (int)puVar6;
        iVar14 = (int)(ulong128 *)param_1 +
                 (-(uint)(puVar16 < puVar6) -
                 ((int)((ulonglong)lVar1 >> 0x20) + (int)(uVar26 >> 0x20) * (int)param_1._8_4_));
        do {
          if (((int)(uVar26 >> 0x20) == 0) &&
             (lVar1 = (uVar26 & 0xffffffff) * ZEXT48(puVar20),
             uVar17 = (uint)((ulonglong)lVar1 >> 0x20),
             uVar17 <= uVar11 && (uint)(local_20 < (ulong128 *)lVar1) <= uVar11 - uVar17)) break;
          uVar26 = uVar26 - 1;
          bVar23 = CARRY4(uVar11,(uint)param_1._8_4_);
          uVar11 = uVar11 + (int)param_1._8_4_;
          iVar18 = iVar14 + (uint)bVar23;
          iVar14 = 0;
        } while (iVar18 == 0);
        local_1c = (int)uVar26;
        lVar1 = uVar26 * CONCAT44(param_1._8_4_,puVar20);
        puVar6 = (ulong128 *)lVar1;
        uVar4 = (int)local_20 - (int)puVar6;
        iVar14 = (int)puVar16 + (-(uint)(local_20 < puVar6) - (int)((ulonglong)lVar1 >> 0x20));
        uVar26 = __udivdi3(CONCAT44(iVar14,uVar4),ZEXT48(param_1._8_4_));
        lVar1 = (uVar26 & 0xffffffff) * ZEXT48(param_1._8_4_);
        uVar11 = (uint)lVar1;
        uVar17 = uVar4 - uVar11;
        iVar14 = (iVar14 - ((int)((ulonglong)lVar1 >> 0x20) +
                           (int)(uVar26 >> 0x20) * (int)param_1._8_4_)) - (uint)(uVar4 < uVar11);
        do {
          if (((int)(uVar26 >> 0x20) == 0) &&
             (lVar1 = (uVar26 & 0xffffffff) * ZEXT48(puVar20),
             uVar11 = (uint)((ulonglong)lVar1 >> 0x20),
             uVar11 <= uVar17 && (uint)(local_2c < (ulong128 *)lVar1) <= uVar17 - uVar11)) break;
          uVar26 = uVar26 - 1;
          bVar23 = CARRY4(uVar17,(uint)param_1._8_4_);
          uVar17 = uVar17 + (int)param_1._8_4_;
          iVar18 = iVar14 + (uint)bVar23;
          iVar14 = 0;
        } while (iVar18 == 0);
        lVar1 = uVar26 * CONCAT44(param_1._8_4_,puVar20);
        puVar16 = (ulong128 *)lVar1;
        uVar11 = (int)local_2c - (int)puVar16;
        uVar17 = (uVar4 - (int)((ulonglong)lVar1 >> 0x20)) - (uint)(local_2c < puVar16);
        uVar25 = 0;
      }
      else {
        uVar25 = __udivdi3(CONCAT44((ulong128 *)param_1,in_stack_00000008),uVar3);
        lVar1 = uVar25 * uVar3;
        puVar16 = (ulong128 *)lVar1;
        uVar17 = (int)in_stack_00000008 - (int)puVar16;
        uVar4 = (int)(ulong128 *)param_1 +
                (-(uint)(in_stack_00000008 < puVar16) - (int)((ulonglong)lVar1 >> 0x20));
        uVar11 = 0x1f;
        if (param_1._4_4_ != (ulong128 *)0x0) {
          for (; (uint)param_1._4_4_ >> uVar11 == 0; uVar11 = uVar11 - 1) {
          }
        }
        uVar22 = 0x1f;
        if (param_1._8_4_ != (ulong128 *)0x0) {
          for (; (uint)param_1._8_4_ >> uVar22 == 0; uVar22 = uVar22 - 1) {
          }
        }
        uVar11 = uVar11 ^ 0x1f | 0x20;
        if (param_1._8_4_ != (ulong128 *)0x0) {
          uVar11 = uVar22 ^ 0x1f;
        }
        bVar8 = (byte)uVar11;
        if (uVar11 != 0) {
          puVar16 = (ulong128 *)((int)in_EDX << (bVar8 & 0x1f));
          local_2c = puVar16;
          if ((uVar11 & 0x20) != 0) {
            local_2c = (ulong128 *)0x0;
          }
          local_20 = (ulong128 *)
                     ((int)__return_storage_ptr__ << (bVar8 & 0x1f) |
                     (uint)in_EDX >> 0x20 - (bVar8 & 0x1f));
          if ((uVar11 & 0x20) != 0) {
            local_20 = puVar16;
          }
          uVar5 = uVar17 << (bVar8 & 0x1f);
          uVar22 = uVar5;
          if ((uVar11 & 0x20) != 0) {
            uVar22 = 0;
          }
          uVar4 = uVar4 << (bVar8 & 0x1f) | uVar17 >> 0x20 - (bVar8 & 0x1f);
          if ((uVar11 & 0x20) != 0) {
            uVar4 = uVar5;
          }
          puVar16 = (ulong128 *)((int)param_1._4_4_ << (bVar8 & 0x1f));
          local_30 = puVar16;
          if ((uVar11 & 0x20) != 0) {
            local_30 = (ulong128 *)0x0;
          }
          param_1._8_4_ =
               (ulong128 *)
               ((int)param_1._8_4_ << (bVar8 & 0x1f) | (uint)param_1._4_4_ >> 0x20 - (bVar8 & 0x1f))
          ;
          if ((uVar11 & 0x20) != 0) {
            param_1._8_4_ = puVar16;
          }
          bVar9 = -bVar8;
          uVar5 = (uint)__return_storage_ptr__ >> (bVar9 & 0x1f);
          uVar11 = uVar5;
          uVar17 = (uint)in_EDX >> (bVar9 & 0x1f) |
                   (int)__return_storage_ptr__ << 0x20 - (bVar9 & 0x1f);
          if ((bVar9 & 0x20) != 0) {
            uVar11 = 0;
            uVar17 = uVar5;
          }
          uVar17 = uVar17 | uVar22;
          uVar4 = uVar4 | uVar11;
        }
        uVar26 = __udivdi3(CONCAT44(uVar4,uVar17),ZEXT48(param_1._8_4_));
        lVar1 = (uVar26 & 0xffffffff) * ZEXT48(param_1._8_4_);
        uVar11 = (uint)lVar1;
        uVar22 = uVar17 - uVar11;
        iVar14 = (uVar4 - ((int)((ulonglong)lVar1 >> 0x20) +
                          (int)(uVar26 >> 0x20) * (int)param_1._8_4_)) - (uint)(uVar17 < uVar11);
        do {
          if (((int)(uVar26 >> 0x20) == 0) &&
             (lVar1 = (uVar26 & 0xffffffff) * ZEXT48(local_30),
             uVar11 = (uint)((ulonglong)lVar1 >> 0x20),
             uVar11 <= uVar22 && (uint)(local_20 < (ulong128 *)lVar1) <= uVar22 - uVar11)) break;
          uVar26 = uVar26 - 1;
          bVar23 = CARRY4(uVar22,(uint)param_1._8_4_);
          uVar22 = uVar22 + (int)param_1._8_4_;
          iVar18 = iVar14 + (uint)bVar23;
          iVar14 = 0;
        } while (iVar18 == 0);
        local_1c = (int)uVar26;
        lVar1 = uVar26 * CONCAT44(param_1._8_4_,local_30);
        puVar16 = (ulong128 *)lVar1;
        uVar4 = (int)local_20 - (int)puVar16;
        iVar14 = (uVar17 - (int)((ulonglong)lVar1 >> 0x20)) - (uint)(local_20 < puVar16);
        uVar26 = __udivdi3(CONCAT44(iVar14,uVar4),ZEXT48(param_1._8_4_));
        lVar1 = (uVar26 & 0xffffffff) * ZEXT48(param_1._8_4_);
        uVar11 = (uint)lVar1;
        uVar17 = uVar4 - uVar11;
        iVar14 = (iVar14 - ((int)((ulonglong)lVar1 >> 0x20) +
                           (int)(uVar26 >> 0x20) * (int)param_1._8_4_)) - (uint)(uVar4 < uVar11);
        do {
          if (((int)(uVar26 >> 0x20) == 0) &&
             (lVar1 = (uVar26 & 0xffffffff) * ZEXT48(local_30),
             uVar11 = (uint)((ulonglong)lVar1 >> 0x20),
             uVar11 <= uVar17 && (uint)(local_2c < (ulong128 *)lVar1) <= uVar17 - uVar11)) break;
          uVar26 = uVar26 - 1;
          bVar23 = CARRY4(uVar17,(uint)param_1._8_4_);
          uVar17 = uVar17 + (int)param_1._8_4_;
          iVar18 = iVar14 + (uint)bVar23;
          iVar14 = 0;
        } while (iVar18 == 0);
        lVar1 = uVar26 * CONCAT44(param_1._8_4_,local_30);
        puVar16 = (ulong128 *)lVar1;
        uVar11 = (int)local_2c - (int)puVar16;
        uVar17 = (uVar4 - (int)((ulonglong)lVar1 >> 0x20)) - (uint)(local_2c < puVar16);
      }
      local_18 = (uint)uVar26;
      uVar22 = uVar17 >> (bVar8 & 0x1f);
      uVar4 = uVar22;
      uVar11 = uVar11 >> (bVar8 & 0x1f) | uVar17 << 0x20 - (bVar8 & 0x1f);
      if ((bVar8 & 0x20) != 0) {
        uVar4 = 0;
        uVar11 = uVar22;
      }
      uVar17 = local_1c + (int)(uVar26 >> 0x20);
      if (param_2._4_4_ != (uint *)0x0) {
        *param_2._4_4_ = uVar11;
        param_2._4_4_[1] = uVar4;
        param_2._4_4_[3] = 0;
        param_2._4_4_[2] = 0;
      }
      goto LAB_004345b3;
    }
    uVar11 = 0x1f;
    if (param_1._12_4_ != (ulong128 *)0x0) {
      for (; (uint)param_1._12_4_ >> uVar11 == 0; uVar11 = uVar11 - 1) {
      }
    }
    uVar17 = 0x1f;
    if ((ulong128 *)param_2 != (ulong128 *)0x0) {
      for (; (uint)(ulong128 *)param_2 >> uVar17 == 0; uVar17 = uVar17 - 1) {
      }
    }
    uVar11 = uVar11 ^ 0x1f | 0x20;
    if ((ulong128 *)param_2 != (ulong128 *)0x0) {
      uVar11 = uVar17 ^ 0x1f;
    }
    if (uVar11 == 0) {
      local_18 = 1;
      if (param_2._4_4_ != (uint *)0x0) {
        *param_2._4_4_ = (int)in_EDX - (int)param_1._4_4_;
        local_18 = 1;
        uVar11 = (uint)(__return_storage_ptr__ < param_1._8_4_ ||
                       (uint)((int)__return_storage_ptr__ - (int)param_1._8_4_) <
                       (uint)(in_EDX < param_1._4_4_));
        param_2._4_4_[2] = ((int)in_stack_00000008 - (int)param_1._12_4_) - uVar11;
        param_2._4_4_[1] =
             ((int)__return_storage_ptr__ - (int)param_1._8_4_) - (uint)(in_EDX < param_1._4_4_);
        param_2._4_4_[3] =
             (int)(ulong128 *)param_1 +
             (-(uint)(in_stack_00000008 < param_1._12_4_ ||
                     (uint)((int)in_stack_00000008 - (int)param_1._12_4_) < uVar11) -
             (int)(ulong128 *)param_2);
      }
      goto LAB_00433d02;
    }
    bVar9 = (byte)uVar11;
    bVar8 = -bVar9;
    uVar4 = (uint)__return_storage_ptr__ >> (bVar8 & 0x1f);
    uVar17 = uVar4;
    if ((bVar8 & 0x20) != 0) {
      uVar17 = 0;
    }
    uVar22 = (uint)in_EDX >> (bVar8 & 0x1f) | (int)__return_storage_ptr__ << 0x20 - (bVar8 & 0x1f);
    if ((bVar8 & 0x20) != 0) {
      uVar22 = uVar4;
    }
    uVar5 = (uint)(ulong128 *)param_1 >> (bVar8 & 0x1f);
    uVar4 = uVar5;
    if ((bVar8 & 0x20) != 0) {
      uVar4 = 0;
    }
    uVar13 = (uint)in_stack_00000008 >> (bVar8 & 0x1f) |
             (int)(ulong128 *)param_1 << 0x20 - (bVar8 & 0x1f);
    if ((bVar8 & 0x20) != 0) {
      uVar13 = uVar5;
    }
    uVar12 = (uint)param_1._8_4_ >> (bVar8 & 0x1f);
    uVar5 = uVar12;
    if ((bVar8 & 0x20) != 0) {
      uVar5 = 0;
    }
    uVar10 = (uint)param_1._4_4_ >> (bVar8 & 0x1f) | (int)param_1._8_4_ << 0x20 - (bVar8 & 0x1f);
    if ((bVar8 & 0x20) != 0) {
      uVar10 = uVar12;
    }
    uVar12 = (int)in_stack_00000008 << (bVar9 & 0x1f);
    local_34 = uVar12;
    if ((uVar11 & 0x20) != 0) {
      local_34 = 0;
    }
    local_18 = (int)(ulong128 *)param_1 << (bVar9 & 0x1f) |
               (uint)in_stack_00000008 >> 0x20 - (bVar9 & 0x1f);
    if ((uVar11 & 0x20) != 0) {
      local_18 = uVar12;
    }
    uVar12 = (int)param_1._12_4_ << (bVar9 & 0x1f);
    local_28 = uVar12;
    if ((uVar11 & 0x20) != 0) {
      local_28 = 0;
    }
    uVar21 = (int)(ulong128 *)param_2 << (bVar9 & 0x1f) |
             (uint)param_1._12_4_ >> 0x20 - (bVar9 & 0x1f);
    if ((uVar11 & 0x20) != 0) {
      uVar21 = uVar12;
    }
    local_28 = local_28 | uVar10;
    local_18 = local_18 | uVar17;
    uVar21 = uVar21 | uVar5;
    uVar11 = 0x1f;
    if (local_28 != 0) {
      for (; local_28 >> uVar11 == 0; uVar11 = uVar11 - 1) {
      }
    }
    local_34 = local_34 | uVar22;
    uVar17 = 0x1f;
    if (uVar21 != 0) {
      for (; uVar21 >> uVar17 == 0; uVar17 = uVar17 - 1) {
      }
    }
    uVar11 = uVar11 ^ 0x1f | 0x20;
    if (uVar21 != 0) {
      uVar11 = uVar17 ^ 0x1f;
    }
    if (uVar11 != 0) {
      bVar8 = (byte)uVar11;
      uVar22 = local_34 << (bVar8 & 0x1f);
      uVar17 = uVar22;
      if ((uVar11 & 0x20) != 0) {
        uVar17 = 0;
      }
      uVar5 = local_18 << (bVar8 & 0x1f) | local_34 >> 0x20 - (bVar8 & 0x1f);
      if ((uVar11 & 0x20) != 0) {
        uVar5 = uVar22;
      }
      uVar12 = uVar13 << (bVar8 & 0x1f);
      uVar22 = uVar12;
      if ((uVar11 & 0x20) != 0) {
        uVar22 = 0;
      }
      uVar4 = uVar4 << (bVar8 & 0x1f) | uVar13 >> 0x20 - (bVar8 & 0x1f);
      if ((uVar11 & 0x20) != 0) {
        uVar4 = uVar12;
      }
      uVar13 = local_28 << (bVar8 & 0x1f);
      uVar12 = uVar13;
      if ((uVar11 & 0x20) != 0) {
        uVar12 = 0;
      }
      uVar21 = uVar21 << (bVar8 & 0x1f) | local_28 >> 0x20 - (bVar8 & 0x1f);
      if ((uVar11 & 0x20) != 0) {
        uVar21 = uVar13;
      }
      bVar8 = -bVar8;
      uVar10 = local_18 >> (bVar8 & 0x1f);
      uVar11 = uVar10;
      uVar13 = local_34 >> (bVar8 & 0x1f) | local_18 << 0x20 - (bVar8 & 0x1f);
      if ((bVar8 & 0x20) != 0) {
        uVar11 = 0;
        uVar13 = uVar10;
      }
      uVar4 = uVar4 | uVar11;
      uVar13 = uVar13 | uVar22;
      local_34 = uVar17;
      local_28 = uVar12;
      local_18 = uVar5;
    }
    uVar26 = __udivdi3(CONCAT44(uVar4,uVar13),(ulonglong)uVar21);
    lVar1 = (uVar26 & 0xffffffff) * (ulonglong)uVar21;
    uVar11 = (uint)lVar1;
    uVar17 = uVar13 - uVar11;
    iVar14 = (uVar4 - ((int)((ulonglong)lVar1 >> 0x20) + (int)(uVar26 >> 0x20) * uVar21)) -
             (uint)(uVar13 < uVar11);
    do {
      if (((int)(uVar26 >> 0x20) == 0) &&
         (lVar1 = (uVar26 & 0xffffffff) * (ulonglong)local_28,
         uVar11 = (uint)((ulonglong)lVar1 >> 0x20),
         uVar11 <= uVar17 && (uint)(local_18 < (uint)lVar1) <= uVar17 - uVar11)) break;
      uVar26 = uVar26 - 1;
      bVar23 = CARRY4(uVar17,uVar21);
      uVar17 = uVar17 + uVar21;
      iVar18 = iVar14 + (uint)bVar23;
      iVar14 = 0;
    } while (iVar18 == 0);
    lVar1 = uVar26 * CONCAT44(uVar21,local_28);
    uVar11 = (uint)lVar1;
    uVar4 = local_18 - uVar11;
    iVar14 = (uVar13 - (int)((ulonglong)lVar1 >> 0x20)) - (uint)(local_18 < uVar11);
    uVar27 = __udivdi3(CONCAT44(iVar14,uVar4),(ulonglong)uVar21);
    lVar1 = (uVar27 & 0xffffffff) * (ulonglong)uVar21;
    uVar11 = (uint)lVar1;
    uVar17 = uVar4 - uVar11;
    iVar14 = (iVar14 - ((int)((ulonglong)lVar1 >> 0x20) + (int)(uVar27 >> 0x20) * uVar21)) -
             (uint)(uVar4 < uVar11);
    do {
      if (((int)(uVar27 >> 0x20) == 0) &&
         (lVar1 = (uVar27 & 0xffffffff) * (ulonglong)local_28,
         uVar11 = (uint)((ulonglong)lVar1 >> 0x20),
         uVar11 <= uVar17 && (uint)(local_34 < (uint)lVar1) <= uVar17 - uVar11)) break;
      uVar27 = uVar27 - 1;
      bVar23 = CARRY4(uVar17,uVar21);
      uVar17 = uVar17 + uVar21;
      iVar18 = iVar14 + (uint)bVar23;
      iVar14 = 0;
    } while (iVar18 == 0);
    local_18 = (uint)uVar27;
    uVar17 = (int)(uVar27 >> 0x20) + (int)uVar26;
    uVar26 = ZEXT48(param_1._4_4_) * (uVar27 & 0xffffffff);
    puVar6 = (ulong128 *)uVar26;
    lVar1 = ZEXT48(param_1._8_4_) * (uVar27 & 0xffffffff) + (uVar26 >> 0x20);
    uVar4 = (uint)lVar1;
    uVar13 = (uint)((ulonglong)lVar1 >> 0x20);
    uVar12 = (uint)(ZEXT48(param_1._4_4_) * (ulonglong)uVar17 >> 0x20);
    uVar11 = (uint)(ZEXT48(param_1._4_4_) * (ulonglong)uVar17);
    puVar7 = (ulong128 *)(uVar11 + uVar4);
    uVar11 = (uint)CARRY4(uVar11,uVar4);
    uVar4 = uVar12 + uVar13;
    uVar10 = uVar4 + uVar11;
    uVar22 = (uint)(ZEXT48(param_1._8_4_) * (ulonglong)uVar17);
    uVar5 = uVar22 + uVar10;
    uVar12 = (int)(ZEXT48(param_1._8_4_) * (ulonglong)uVar17 >> 0x20) +
             (uint)(CARRY4(uVar12,uVar13) || CARRY4(uVar4,uVar11)) + (uint)CARRY4(uVar22,uVar10);
    uVar26 = ZEXT48(param_1._12_4_) * (uVar27 & 0xffffffff);
    uVar4 = (uint)uVar26;
    lVar1 = ZEXT48((ulong128 *)param_2) * (uVar27 & 0xffffffff) + (uVar26 >> 0x20);
    uVar22 = (uint)lVar1;
    uVar10 = (uint)((ulonglong)lVar1 >> 0x20);
    uVar21 = (uint)(ZEXT48(param_1._12_4_) * (ulonglong)uVar17 >> 0x20);
    uVar11 = (uint)(ZEXT48(param_1._12_4_) * (ulonglong)uVar17);
    uVar19 = uVar11 + uVar22;
    uVar11 = (uint)CARRY4(uVar11,uVar22);
    uVar22 = uVar21 + uVar10;
    uVar15 = uVar22 + uVar11;
    uVar13 = (uint)(ZEXT48((ulong128 *)param_2) * (ulonglong)uVar17);
    puVar16 = (ulong128 *)(uVar4 + uVar5);
    uVar4 = (uint)CARRY4(uVar4,uVar5);
    uVar5 = uVar19 + uVar12;
    puVar20 = (ulong128 *)(uVar5 + uVar4);
    iVar14 = -(uint)(CARRY4(uVar19,uVar12) || CARRY4(uVar5,uVar4));
    if (((iVar14 != uVar13 + uVar15 ||
          (int)(ZEXT48((ulong128 *)param_2) * (ulonglong)uVar17 >> 0x20) +
          (uint)(CARRY4(uVar21,uVar10) || CARRY4(uVar22,uVar11)) + (uint)CARRY4(uVar13,uVar15) !=
          iVar14) ||
        ((ulong128 *)param_1 < puVar20 ||
         (uint)((int)(ulong128 *)param_1 - (int)puVar20) < (uint)(in_stack_00000008 < puVar16))) ||
       ((puVar20 == (ulong128 *)param_1 && puVar16 == in_stack_00000008 &&
        (__return_storage_ptr__ < puVar7 ||
         (uint)((int)__return_storage_ptr__ - (int)puVar7) < (uint)(in_EDX < puVar6))))) {
      bVar23 = local_18 != 0;
      local_18 = local_18 + -1;
      uVar17 = (uVar17 - 1) + (uint)bVar23;
      bVar23 = puVar6 < param_1._4_4_;
      puVar6 = (ulong128 *)((int)puVar6 - (int)param_1._4_4_);
      bVar24 = puVar7 < param_1._8_4_;
      uVar11 = (int)puVar7 - (int)param_1._8_4_;
      puVar7 = (ulong128 *)(uVar11 - bVar23);
      puVar2 = (ulong128 *)-(uint)(bVar24 || uVar11 < bVar23);
      bVar23 = CARRY4((uint)puVar16,(int)puVar2 - (int)param_1._12_4_);
      puVar16 = (ulong128 *)((int)puVar16 + ((int)puVar2 - (int)param_1._12_4_));
      puVar20 = (ulong128 *)
                ((int)puVar20 +
                (int)puVar2 +
                (uint)bVar23 + (-(uint)(puVar2 < param_1._12_4_) - (int)(ulong128 *)param_2));
    }
    if (param_2._4_4_ != (uint *)0x0) {
      *param_2._4_4_ = (int)in_EDX - (int)puVar6;
      uVar11 = (uint)(__return_storage_ptr__ < puVar7 ||
                     (uint)((int)__return_storage_ptr__ - (int)puVar7) < (uint)(in_EDX < puVar6));
      param_2._4_4_[1] = ((int)__return_storage_ptr__ - (int)puVar7) - (uint)(in_EDX < puVar6);
      param_2._4_4_[2] = ((int)in_stack_00000008 - (int)puVar16) - uVar11;
      param_2._4_4_[3] =
           (int)(ulong128 *)param_1 +
           ((-(uint)(in_stack_00000008 < puVar16) - (int)puVar20) -
           (uint)((uint)((int)in_stack_00000008 - (int)puVar16) < uVar11));
    }
  }
  uVar25 = 0;
LAB_004345b3:
  *(uint *)in_ECX = local_18;
  *(uint *)((int)in_ECX + 4) = uVar17;
  *(ulong64 *)((int)in_ECX + 8) = uVar25;
  return in_ECX;
}

