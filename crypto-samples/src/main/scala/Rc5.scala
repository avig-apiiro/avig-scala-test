package crypto.rc5

import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.SecureRandom
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.RC5ParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.engines.RC532Engine
import org.bouncycastle.crypto.engines.RC564Engine
import org.bouncycastle.crypto.macs.CBCBlockCipherMac
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.crypto.params.RC5Parameters
import org.bouncycastle.jce.provider.BouncyCastleProvider

object Rc5Samples {
  private val plaintext: Array[Byte] = "sample plaintext".getBytes(StandardCharsets.UTF_8)

  private def randomBytes(length: Int): Array[Byte] = {
    val bytes = new Array[Byte](length)
    new SecureRandom().nextBytes(bytes)
    bytes
  }

  def rc5WithJcaKeyGenerator(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("RC5", "BC")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("RC5/CBC/PKCS5Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, new RC5ParameterSpec(0x10, 12, 32, randomBytes(8)))
    cipher.doFinal(plaintext)
  }

  def rc5WithJcaSecretKeySpec(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val key = new SecretKeySpec(randomBytes(16), "RC5")
    val cipher = Cipher.getInstance("RC5/ECB/PKCS5Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, new RC5ParameterSpec(0x10, 16, 32))
    cipher.doFinal(plaintext)
  }

  def rc5Word64WithJcaKeyGenerator(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("RC5-64", "BC")
    keyGenerator.init(256)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("RC5-64/CBC/PKCS5Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, new RC5ParameterSpec(0x10, 16, 64, randomBytes(16)))
    val parameters = AlgorithmParameters.getInstance("RC5-64", "BC")
    parameters.init(cipher.getParameters.getEncoded)
    cipher.doFinal(plaintext)
  }

  def rc5Word32WithJcaAlias(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("RC5-32", "BC")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val iv = randomBytes(8)
    val parameters = AlgorithmParameters.getInstance("RC5", "BC")
    parameters.init(new IvParameterSpec(iv))
    val cipher = Cipher.getInstance("RC5-32/CBC/PKCS5Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, new RC5ParameterSpec(0x10, 12, 32, iv))
    cipher.doFinal(plaintext)
  }

  def rc5WordSize64WithJcaSecretKeySpec(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val key = new SecretKeySpec(randomBytes(32), "RC5-64")
    val cipher = Cipher.getInstance("RC5-64/ECB/PKCS5Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, new RC5ParameterSpec(0x10, 16, 64))
    cipher.doFinal(plaintext)
  }

  def rc5MacWithJca(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val key = new SecretKeySpec(randomBytes(16), "RC5")
    val mac = Mac.getInstance("RC5MAC", "BC")
    mac.init(key)
    mac.doFinal(plaintext)
    val cfb8Mac = Mac.getInstance("RC5MAC/CFB8", "BC")
    cfb8Mac.init(key)
    cfb8Mac.doFinal(plaintext)
  }

  def rc5WithBouncyCastleLightweight(): Unit = {
    val cipher = new PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(new RC532Engine()), new PKCS7Padding())
    cipher.init(true, new ParametersWithIV(new RC5Parameters(randomBytes(16), 12), randomBytes(8)))
    val output = new Array[Byte](cipher.getOutputSize(plaintext.length))
    val length = cipher.processBytes(plaintext, 0, plaintext.length, output, 0)
    cipher.doFinal(output, length)
  }

  def rc5Word64WithBouncyCastleLightweight(): Unit = {
    val cipher = new PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(new RC564Engine()), new PKCS7Padding())
    cipher.init(true, new ParametersWithIV(new RC5Parameters(randomBytes(32), 16), randomBytes(16)))
    val output = new Array[Byte](cipher.getOutputSize(plaintext.length))
    val length = cipher.processBytes(plaintext, 0, plaintext.length, output, 0)
    cipher.doFinal(output, length)
  }

  def rc5CbcMacWithBouncyCastleLightweight(): Unit = {
    val mac = new CBCBlockCipherMac(new RC532Engine())
    mac.init(new RC5Parameters(randomBytes(16), 12))
    mac.update(plaintext, 0, plaintext.length)
    val output = new Array[Byte](mac.getMacSize)
    mac.doFinal(output, 0)
  }
}
