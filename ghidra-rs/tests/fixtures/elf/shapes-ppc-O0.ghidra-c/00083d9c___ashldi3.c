
i64 __ashldi3(i64 a,i32 b)

{
  uint in__r4;
  uint in__r5;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i64,false) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,false) output@[???] */
  if ((int)in__r5 < 0x20) {
    if (in__r5 != 0) {
      return CONCAT44(b << (in__r5 & 0x3f) | in__r4 >> (-in__r5 & 0x1f),in__r4 << (in__r5 & 0x3f));
    }
  }
  else {
    b = in__r4 << (in__r5 & 0x1f);
    in__r4 = 0;
  }
  return CONCAT44(b,in__r4);
}

