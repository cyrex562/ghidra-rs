
uint union_swap(uint v)

{
  undefined1 uVar1;
  undefined1 uVar2;
  undefined4 local_8;
  
                    /* Unresolved local var: word w@[???]
                       Unresolved local var: uchar t@[???] */
  local_8._0_1_ = (undefined1)v;
  uVar1 = (undefined1)local_8;
  local_8._3_1_ = (undefined1)(v >> 0x18);
  local_8._1_1_ = (undefined1)(v >> 8);
  uVar2 = local_8._1_1_;
  local_8._2_1_ = (undefined1)(v >> 0x10);
  local_8._0_2_ = CONCAT11(local_8._2_1_,local_8._3_1_);
  local_8 = CONCAT13(uVar1,CONCAT12(uVar2,(undefined2)local_8));
  return local_8;
}

