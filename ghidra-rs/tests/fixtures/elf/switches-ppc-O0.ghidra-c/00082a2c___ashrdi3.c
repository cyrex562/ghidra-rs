
i64 __ashrdi3(i64 a,i32 b)

{
  uint in__r4;
  uint in__r5;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i64,true) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,true) output@[???] */
  if ((int)in__r5 < 0x20) {
    if (in__r5 != 0) {
      return CONCAT44(b >> (in__r5 & 0x3f),b << (-in__r5 & 0x1f) | in__r4 >> (in__r5 & 0x3f));
    }
  }
  else {
    in__r4 = b >> (in__r5 & 0x1f);
    b = b >> 0x1f;
  }
  return CONCAT44(b,in__r4);
}

