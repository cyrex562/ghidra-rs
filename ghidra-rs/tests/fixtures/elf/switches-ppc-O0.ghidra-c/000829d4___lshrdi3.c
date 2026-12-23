
i64 __lshrdi3(i64 a,i32 b)

{
  uint in__r4;
  uint in__r5;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i64,false) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,false) output@[???] */
  if ((int)in__r5 < 0x20) {
    if (in__r5 != 0) {
      return CONCAT44((uint)b >> (in__r5 & 0x3f),b << (-in__r5 & 0x1f) | in__r4 >> (in__r5 & 0x3f));
    }
  }
  else {
    in__r4 = (uint)b >> (in__r5 & 0x1f);
    b = 0;
  }
  return CONCAT44(b,in__r4);
}

