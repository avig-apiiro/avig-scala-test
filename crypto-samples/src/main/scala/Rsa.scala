package crypto.rsa

import cats.effect.IO
import cats.effect.unsafe.implicits.global
import com.amazonaws.services.kms.AWSKMSClientBuilder
import com.amazonaws.services.kms.model.{CreateKeyRequest => CreateKeyRequestV1}
import com.amazonaws.services.kms.model.{EncryptRequest => EncryptRequestV1}
import com.azure.identity.DefaultAzureCredentialBuilder
import com.azure.security.keyvault.keys.KeyClientBuilder
import com.azure.security.keyvault.keys.cryptography.CryptographyClientBuilder
import com.azure.security.keyvault.keys.cryptography.models.EncryptionAlgorithm
import com.azure.security.keyvault.keys.cryptography.models.KeyWrapAlgorithm
import com.azure.security.keyvault.keys.models.CreateRsaKeyOptions
import com.google.cloud.kms.v1.CryptoKey
import com.google.cloud.kms.v1.CryptoKey.CryptoKeyPurpose
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm
import com.google.cloud.kms.v1.CryptoKeyVersionTemplate
import com.google.cloud.kms.v1.KeyManagementServiceClient
import com.google.cloud.kms.v1.KeyRingName
import com.google.crypto.tink.aead.subtle.AesGcmFactory
import com.google.crypto.tink.hybrid.subtle.RsaKemHybridEncrypt
import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.RSAEncrypter
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import io.jsonwebtoken.Jwts
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.encodings.OAEPEncoding
import org.bouncycastle.crypto.encodings.PKCS1Encoding
import org.bouncycastle.crypto.engines.RSABlindedEngine
import org.bouncycastle.crypto.engines.RSAEngine
import org.bouncycastle.crypto.generators.KDF2BytesGenerator
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator
import org.bouncycastle.crypto.kems.RSAKEMGenerator
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.jose4j.jwe.ContentEncryptionAlgorithmIdentifiers
import org.jose4j.jwe.JsonWebEncryption
import org.jose4j.jwe.KeyManagementAlgorithmIdentifiers
import org.jose4j.jwk.RsaJwkGenerator
import org.springframework.security.crypto.encrypt.RsaAlgorithm
import org.springframework.security.crypto.encrypt.RsaRawEncryptor
import org.springframework.security.crypto.encrypt.RsaSecretEncryptor
import org.springframework.security.crypto.keygen.KeyGenerators
import software.amazon.awssdk.core.SdkBytes
import software.amazon.awssdk.services.kms.KmsClient
import software.amazon.awssdk.services.kms.model.CreateKeyRequest
import software.amazon.awssdk.services.kms.model.EncryptRequest
import software.amazon.awssdk.services.kms.model.EncryptionAlgorithmSpec
import software.amazon.awssdk.services.kms.model.KeySpec
import software.amazon.awssdk.services.kms.model.KeyUsageType
import tsec.signature.jca.SHA256withRSA

object RsaSamples {
  private val plaintext: Array[Byte] = "sample plaintext".getBytes(StandardCharsets.UTF_8)
  private val contextInfo: Array[Byte] = "sample context".getBytes(StandardCharsets.UTF_8)

  private def randomBytes(length: Int): Array[Byte] = {
    val bytes = new Array[Byte](length)
    new SecureRandom().nextBytes(bytes)
    bytes
  }

  def rsaOaepWithJca(): Unit = {
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
    keyPairGenerator.initialize(3072)
    val keyPair = keyPairGenerator.generateKeyPair()
    val cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    val oaepSpec = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
    cipher.init(Cipher.ENCRYPT_MODE, keyPair.getPublic, oaepSpec)
    cipher.doFinal(plaintext)
  }

  def rsaPkcs1WithJcaKeyFactory(): Unit = {
    val encodedPublicKey = randomBytes(294)
    val publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(encodedPublicKey))
    val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
    cipher.init(Cipher.ENCRYPT_MODE, publicKey)
    cipher.doFinal(plaintext)
  }

  def rsaKeyWrapWithJcaKeyGenParameterSpec(): Unit = {
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
    keyPairGenerator.initialize(new RSAKeyGenParameterSpec(4096, RSAKeyGenParameterSpec.F4))
    val keyPair = keyPairGenerator.generateKeyPair()
    val dataKey = new SecretKeySpec(randomBytes(32), "AES")
    val cipher = Cipher.getInstance("RSA")
    cipher.init(Cipher.WRAP_MODE, keyPair.getPublic)
    cipher.wrap(dataKey)
  }

  def rsaWithBouncyCastleProvider(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA", "BC")
    keyPairGenerator.initialize(2048)
    val keyPair = keyPairGenerator.generateKeyPair()
    val cipher = Cipher.getInstance("RSA/NONE/OAEPWithSHA256AndMGF1Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, keyPair.getPublic)
    cipher.doFinal(plaintext)
  }

  def rsaOaepWithBouncyCastleLightweight(): Unit = {
    val keyPairGenerator = new RSAKeyPairGenerator()
    keyPairGenerator.init(new RSAKeyGenerationParameters(BigInteger.valueOf(65537), new SecureRandom(), 3072, 112))
    val keyPair = keyPairGenerator.generateKeyPair()
    val cipher = new OAEPEncoding(new RSAEngine(), new SHA256Digest())
    cipher.init(true, keyPair.getPublic)
    cipher.processBlock(plaintext, 0, plaintext.length)
  }

  def rsaPkcs1WithBouncyCastleLightweight(): Unit = {
    val modulus = BigInteger.probablePrime(2048, new SecureRandom())
    val publicKey = new RSAKeyParameters(false, modulus, BigInteger.valueOf(65537))
    val cipher = new PKCS1Encoding(new RSABlindedEngine())
    cipher.init(true, new ParametersWithRandom(publicKey, new SecureRandom()))
    cipher.processBlock(plaintext, 0, plaintext.length)
  }

  def rsaKemWithBouncyCastleLightweight(): Unit = {
    val keyPairGenerator = new RSAKeyPairGenerator()
    keyPairGenerator.init(new RSAKeyGenerationParameters(BigInteger.valueOf(65537), new SecureRandom(), 2048, 112))
    val keyPair = keyPairGenerator.generateKeyPair()
    val kemGenerator = new RSAKEMGenerator(32, new KDF2BytesGenerator(new SHA256Digest()), new SecureRandom())
    val secretWithEncapsulation = kemGenerator.generateEncapsulated(keyPair.getPublic)
    secretWithEncapsulation.getEncapsulation
  }

  def rsaKemWithGoogleTink(): Unit = {
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
    keyPairGenerator.initialize(3072)
    val keyPair = keyPairGenerator.generateKeyPair()
    val hybridEncrypt = new RsaKemHybridEncrypt(keyPair.getPublic.asInstanceOf[RSAPublicKey], "HmacSha256", randomBytes(16), new AesGcmFactory(16))
    hybridEncrypt.encrypt(plaintext, contextInfo)
  }

  def rsaWithNimbusJoseJwe(): Unit = {
    val recipientKey = new RSAKeyGenerator(2048).keyID("sample-rsa-key").generate()
    val header = new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM)
    val jweObject = new JWEObject(header, new Payload("sample plaintext"))
    jweObject.encrypt(new RSAEncrypter(recipientKey.toRSAPublicKey))
    jweObject.serialize()
  }

  def rsaWithNimbusJoseJweHeaderBuilder(): Unit = {
    val recipientKey = new RSAKeyGenerator(3072).keyID("sample-rsa-key").generate()
    val header = new JWEHeader.Builder(JWEAlgorithm.RSA1_5, EncryptionMethod.A128CBC_HS256)
      .keyID(recipientKey.getKeyID)
      .build()
    val jweObject = new JWEObject(header, new Payload("sample plaintext"))
    jweObject.encrypt(new RSAEncrypter(recipientKey))
    jweObject.serialize()
  }

  def rsaWithJjwtJwe(): Unit = {
    val keyPair = Jwts.SIG.RS256.keyPair().build()
    Jwts.builder()
      .subject("sample")
      .encryptWith(keyPair.getPublic, Jwts.KEY.RSA_OAEP_256, Jwts.ENC.A256GCM)
      .compact()
  }

  def rsaWithJose4jJwe(): Unit = {
    val recipientKey = RsaJwkGenerator.generateJwk(2048)
    val jwe = new JsonWebEncryption()
    jwe.setPlaintext("sample plaintext")
    jwe.setAlgorithmHeaderValue(KeyManagementAlgorithmIdentifiers.RSA_OAEP_256)
    jwe.setEncryptionMethodHeaderParameter(ContentEncryptionAlgorithmIdentifiers.AES_128_CBC_HMAC_SHA_256)
    jwe.setKey(recipientKey.getPublicKey)
    jwe.getCompactSerialization
  }

  def rsaWithSpringSecurityRsaSecretEncryptor(): Unit = {
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
    keyPairGenerator.initialize(2048)
    val encryptor = new RsaSecretEncryptor(keyPairGenerator.generateKeyPair(), RsaAlgorithm.OAEP, KeyGenerators.string().generateKey(), true)
    encryptor.encrypt("sample plaintext")
  }

  def rsaWithSpringSecurityRsaRawEncryptor(): Unit = {
    val encryptor = new RsaRawEncryptor(RsaAlgorithm.DEFAULT)
    encryptor.encrypt(plaintext)
  }

  def rsaWithTsec(): Unit = {
    val program: IO[Array[Byte]] = for {
      keyPair <- SHA256withRSA.generateKeyPair[IO]
      signature <- SHA256withRSA.sign[IO](plaintext, keyPair.privateKey)
    } yield signature
    program.unsafeRunSync()
  }

  def rsaWithAwsKms(): Unit = {
    val kmsClient = KmsClient.create()
    val createKeyRequest = CreateKeyRequest.builder()
      .keySpec(KeySpec.RSA_3072)
      .keyUsage(KeyUsageType.ENCRYPT_DECRYPT)
      .build()
    val keyId = kmsClient.createKey(createKeyRequest).keyMetadata().keyId()
    val encryptRequest = EncryptRequest.builder()
      .keyId(keyId)
      .plaintext(SdkBytes.fromByteArray(plaintext))
      .encryptionAlgorithm(EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256)
      .build()
    kmsClient.encrypt(encryptRequest)
  }

  def rsaWithAwsKmsSdkV1(): Unit = {
    val kmsClient = AWSKMSClientBuilder.defaultClient()
    val createKeyRequest = new CreateKeyRequestV1()
    createKeyRequest.setKeySpec("RSA_2048")
    createKeyRequest.setKeyUsage("ENCRYPT_DECRYPT")
    val keyId = kmsClient.createKey(createKeyRequest).getKeyMetadata.getKeyId
    val encryptRequest = new EncryptRequestV1()
      .withKeyId(keyId)
      .withPlaintext(ByteBuffer.wrap(plaintext))
      .withEncryptionAlgorithm("RSAES_OAEP_SHA_1")
    kmsClient.encrypt(encryptRequest)
  }

  def rsaWithGcpKms(): Unit = {
    val kmsClient = KeyManagementServiceClient.create()
    val cryptoKey = CryptoKey.newBuilder()
      .setPurpose(CryptoKeyPurpose.ASYMMETRIC_DECRYPT)
      .setVersionTemplate(CryptoKeyVersionTemplate.newBuilder().setAlgorithm(CryptoKeyVersionAlgorithm.RSA_DECRYPT_OAEP_3072_SHA256))
      .build()
    kmsClient.createCryptoKey(KeyRingName.of("sample-project", "global", "sample-ring"), "sample-rsa-key", cryptoKey)
  }

  def rsaWithAzureKeyVault(): Unit = {
    val credential = new DefaultAzureCredentialBuilder().build()
    val keyClient = new KeyClientBuilder().vaultUrl("https://sample.vault.azure.net").credential(credential).buildClient()
    val rsaKey = keyClient.createRsaKey(new CreateRsaKeyOptions("sample-rsa-key").setKeySize(3072))
    val cryptographyClient = new CryptographyClientBuilder().keyIdentifier(rsaKey.getId).credential(credential).buildClient()
    cryptographyClient.encrypt(EncryptionAlgorithm.RSA_OAEP_256, plaintext)
    cryptographyClient.wrapKey(KeyWrapAlgorithm.RSA_OAEP, randomBytes(32))
  }
}
