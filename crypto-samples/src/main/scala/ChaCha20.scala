package crypto.chacha20

import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import com.goterl.lazysodium.interfaces.Stream.Method
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.ChaCha20ParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.engines.ChaCha7539Engine
import org.bouncycastle.crypto.engines.ChaChaEngine
import org.bouncycastle.crypto.engines.XChaCha20Engine
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.jce.provider.BouncyCastleProvider

object ChaCha20Samples {
  private val plaintext: Array[Byte] = "chacha20 sample".getBytes(StandardCharsets.UTF_8)

  private def randomBytes(size: Int): Array[Byte] = {
    val bytes = new Array[Byte](size)
    new SecureRandom().nextBytes(bytes)
    bytes
  }

  def chacha20WithJca(): Unit = {
    val keyGenerator = KeyGenerator.getInstance("ChaCha20")
    keyGenerator.init(256)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("ChaCha20")
    cipher.init(Cipher.ENCRYPT_MODE, key, new ChaCha20ParameterSpec(randomBytes(12), 1))
    println(cipher.doFinal(plaintext).length)
  }

  def chacha20WithJcaTransformationAndSecretKeySpec(): Unit = {
    val key = new SecretKeySpec(randomBytes(32), "ChaCha20")
    val cipher = Cipher.getInstance("ChaCha20/None/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, new ChaCha20ParameterSpec(randomBytes(12), 0))
    println(cipher.doFinal(plaintext).length)
  }

  def chacha20WithBouncyCastleProvider(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("ChaCha7539", "BC")
    keyGenerator.init(256)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("ChaCha7539", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(randomBytes(12)))
    println(cipher.doFinal(plaintext).length)
  }

  def chacha20OriginalWithBouncyCastleProviderInstance(): Unit = {
    val key = new SecretKeySpec(randomBytes(32), "ChaCha")
    val cipher = Cipher.getInstance("ChaCha", new BouncyCastleProvider())
    cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(randomBytes(8)))
    println(cipher.doFinal(plaintext).length)
  }

  def chacha20WithBouncyCastleLightweight7539(): Unit = {
    val engine = new ChaCha7539Engine()
    engine.init(true, new ParametersWithIV(new KeyParameter(randomBytes(32)), randomBytes(12)))
    val ciphertext = new Array[Byte](plaintext.length)
    engine.processBytes(plaintext, 0, plaintext.length, ciphertext, 0)
    println(ciphertext.length)
  }

  def chacha20WithBouncyCastleLightweightOriginal(): Unit = {
    val engine = new ChaChaEngine(20)
    engine.init(true, new ParametersWithIV(new KeyParameter(randomBytes(32)), randomBytes(8)))
    val ciphertext = new Array[Byte](plaintext.length)
    engine.processBytes(plaintext, 0, plaintext.length, ciphertext, 0)
    println(ciphertext.length)
  }

  def xchacha20WithBouncyCastleLightweight(): Unit = {
    val engine = new XChaCha20Engine()
    engine.init(true, new ParametersWithIV(new KeyParameter(randomBytes(32)), randomBytes(24)))
    val ciphertext = new Array[Byte](plaintext.length)
    engine.processBytes(plaintext, 0, plaintext.length, ciphertext, 0)
    println(ciphertext.length)
  }

  def chacha20WithLazysodium(): Unit = {
    val sodium = new LazySodiumJava(new SodiumJava())
    val key = sodium.cryptoStreamKeygen(Method.CHACHA20_IETF)
    val nonce = sodium.randomBytesBuf(12)
    println(sodium.cryptoStreamXor("chacha20 sample", nonce, key, Method.CHACHA20_IETF))
  }

  def chacha20WithLazysodiumNative(): Unit = {
    val sodium = new LazySodiumJava(new SodiumJava())
    val key = new Array[Byte](32)
    sodium.cryptoStreamChaCha20IetfKeygen(key)
    val nonce = sodium.randomBytesBuf(12)
    val ciphertext = new Array[Byte](plaintext.length)
    sodium.cryptoStreamChaCha20IetfXor(ciphertext, plaintext, plaintext.length.toLong, nonce, key)
    println(ciphertext.length)
  }
}
