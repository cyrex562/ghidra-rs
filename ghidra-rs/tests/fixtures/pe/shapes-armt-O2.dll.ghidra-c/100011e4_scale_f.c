
float scale_f(float param_1,undefined4 param_2)

{
  uint in_fpscr;
  float fVar1;
  
                    /* 0x11e5  32  scale_f */
  fVar1 = (float)VectorSignedToFloat(param_2,(byte)(in_fpscr >> 0x16) & 3);
  return param_1 * fVar1 + 0.5;
}

